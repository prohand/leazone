import * as React from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { ExternalLink, Fingerprint, KeyRound, Loader2, RefreshCw, ShieldCheck } from "lucide-react"
import { api, isApiError, isSessionMissing, ProblemType, setStepUpHandler } from "@/api/client"
import { meQuery, qk, sessionQuery, systemInfoQuery } from "@/api/queries"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Separator } from "@/components/ui/separator"
import { errorMessage } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { onSsoDone, ssoMessage } from "@/lib/sso"
import { authenticate, webauthnSupported } from "@/lib/webauthn"
import { CodeInput } from "./code-input"

/*
 * Global step-up ("Confirmez votre identité") dialog.
 * The fetch wrapper calls the registered handler when an API call fails with
 * urn:leazone:step-up-required; the handler resolves true once the user has
 * re-verified, and the wrapper retries the original request once.
 */
export function StepUpProvider({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = React.useState(false)
  const waiters = React.useRef<Array<(ok: boolean) => void>>([])

  React.useEffect(() => {
    setStepUpHandler(
      () =>
        new Promise<boolean>((resolve) => {
          waiters.current.push(resolve)
          setOpen(true)
        }),
    )
    return () => setStepUpHandler(null)
  }, [])

  const finish = React.useCallback((ok: boolean) => {
    const list = waiters.current
    waiters.current = []
    setOpen(false)
    list.forEach((r) => r(ok))
  }, [])

  return (
    <>
      {children}
      <Dialog open={open} onOpenChange={(o) => !o && finish(false)}>
        <DialogContent className="sm:max-w-sm" onInteractOutside={(e) => e.preventDefault()}>
          {open && <StepUpBody onDone={finish} />}
        </DialogContent>
      </Dialog>
    </>
  )
}

function StepUpBody({ onDone }: { onDone: (ok: boolean) => void }) {
  const qc = useQueryClient()
  const me = useQuery(meQuery)
  const info = useQuery(systemInfoQuery)
  const session = useQuery(sessionQuery)
  const [code, setCode] = React.useState("")
  const [password, setPassword] = React.useState("")
  const [busy, setBusy] = React.useState<"passkey" | "totp" | "password" | null>(null)
  const [error, setError] = React.useState<string | null>(null)

  // Forced MFA setup: the only check asked is a code of a TOTP that the
  // policy no longer accepts, before a passkey replaces it.
  const setup = session.data?.state === "mfa_setup_required"
  const totpUsable = !!me.data?.totpEnabled && me.data?.totpAllowed !== false
  const hasPasskey = (me.data?.passkeyCount ?? 0) > 0 && info.data?.passkeysAvailable !== false && webauthnSupported()
  // A TOTP enabled before the policy switched to "passkey only" is refused by the server (except as a proof in the setup).
  const hasTotp = !!me.data?.totpEnabled && (me.data?.totpAllowed !== false || setup)
  // No usable second factor at all: the server asks for the password, or for a new login at the identity provider.
  const noFactor = !setup && (me.data?.passkeyCount ?? 0) === 0 && !totpUsable
  const usePassword = noFactor && me.data?.passwordStepUp !== false
  const useSso = noFactor && !!me.data?.ssoStepUp

  // Session expired or revoked: the API client already told the user and
  // refreshes the session state (back to the login page). Close the dialog.
  const sessionGone = (e: unknown) => {
    if (!isSessionMissing(e)) return false
    onDone(false)
    return true
  }

  const succeed = (s: unknown) => {
    if (s && typeof s === "object" && "state" in s) qc.setQueryData(qk.session, s)
    onDone(true)
  }

  const viaPasskey = async () => {
    setBusy("passkey")
    setError(null)
    try {
      const begin = await api.post("/auth/step-up/passkey/begin")
      const body = await authenticate(begin)
      succeed(await api.post("/auth/step-up/passkey/finish", { body }))
    } catch (e) {
      if (sessionGone(e)) return
      setError(errorMessage(e))
    } finally {
      setBusy(null)
    }
  }

  const viaTotp = async (value = code) => {
    if (value.length !== 6) return
    setBusy("totp")
    setError(null)
    try {
      succeed(await api.post("/auth/step-up/totp", { body: { code: value } }))
    } catch (e) {
      if (sessionGone(e)) return
      setCode("")
      setError(
        isApiError(e) && (e.status === 401 || e.is(ProblemType.validation)) ? t("Code incorrect.") : errorMessage(e),
      )
    } finally {
      setBusy(null)
    }
  }

  const viaPassword = async () => {
    if (!password) return
    setBusy("password")
    setError(null)
    try {
      succeed(await api.post("/auth/step-up/password", { body: { password } }))
    } catch (e) {
      if (sessionGone(e)) return
      setPassword("")
      setError(isApiError(e) && e.is(ProblemType.validation) ? t("Mot de passe incorrect.") : errorMessage(e))
    } finally {
      setBusy(null)
    }
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle className="flex items-center gap-2">
          <ShieldCheck className="size-5" /> {t("Confirmez votre identité")}
        </DialogTitle>
        <DialogDescription>
          {setup
            ? t("Avant d'ajouter une passkey, entrez un code de l'application TOTP configurée sur votre compte.")
            : usePassword && !useSso
              ? t("Cette action est sensible. Entrez votre mot de passe pour continuer.")
              : t("Cette action est sensible. Vérifiez votre identité pour continuer.")}
        </DialogDescription>
      </DialogHeader>

      {me.isPending ? (
        <div className="flex justify-center py-6">
          <Loader2 className="size-5 animate-spin text-muted-foreground" />
        </div>
      ) : me.isError ? (
        <div className="space-y-3">
          <Alert variant="destructive">
            <AlertDescription>
              {t("Impossible de charger vos méthodes de vérification : {e}", { e: errorMessage(me.error) })}
            </AlertDescription>
          </Alert>
          <Button variant="outline" className="w-full" onClick={() => void me.refetch()} disabled={me.isFetching}>
            {me.isFetching ? <Loader2 className="animate-spin" /> : <RefreshCw />}
            {t("Réessayer")}
          </Button>
        </div>
      ) : (
        <div className="space-y-4">
          {hasPasskey && (
            <Button className="w-full" onClick={viaPasskey} disabled={busy !== null}>
              {busy === "passkey" ? <Loader2 className="animate-spin" /> : <Fingerprint />}
              {t("Utiliser ma passkey")}
            </Button>
          )}
          {hasPasskey && hasTotp && (
            <div className="flex items-center gap-3 text-xs text-muted-foreground">
              <Separator className="flex-1" /> {t("ou")} <Separator className="flex-1" />
            </div>
          )}
          {hasTotp && (
            <form
              className="space-y-2"
              onSubmit={(e) => {
                e.preventDefault()
                void viaTotp()
              }}
            >
              <Label htmlFor="stepup-code">{t("Code de l'application (6 chiffres)")}</Label>
              <CodeInput
                id="stepup-code"
                autoFocus={!hasPasskey}
                value={code}
                onChange={setCode}
                onComplete={(v) => void viaTotp(v)}
                disabled={busy !== null}
              />
              <Button type="submit" variant="outline" className="w-full" disabled={busy !== null || code.length !== 6}>
                {busy === "totp" && <Loader2 className="animate-spin" />}
                {t("Vérifier")}
              </Button>
            </form>
          )}
          {usePassword && (
            <form
              className="space-y-2"
              onSubmit={(e) => {
                e.preventDefault()
                void viaPassword()
              }}
            >
              <Label htmlFor="stepup-password">{t("Mot de passe")}</Label>
              <Input
                id="stepup-password"
                type="password"
                autoComplete="current-password"
                autoFocus
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={busy !== null}
              />
              <Button type="submit" className="w-full" disabled={busy !== null || !password}>
                {busy === "password" ? <Loader2 className="animate-spin" /> : <KeyRound />}
                {t("Vérifier")}
              </Button>
            </form>
          )}
          {usePassword && useSso && (
            <div className="flex items-center gap-3 text-xs text-muted-foreground">
              <Separator className="flex-1" /> {t("ou")} <Separator className="flex-1" />
            </div>
          )}
          {useSso && <SsoStepUp name={info.data?.sso?.name} disabled={busy !== null} onOk={succeed} onSessionGone={sessionGone} />}
          {!hasPasskey && !hasTotp && !usePassword && !useSso && (
            <Alert>
              <AlertDescription>
                {t("Aucune méthode de vérification n'est disponible. Ajoutez une passkey ou une application TOTP dans « Mon compte ».")}
              </AlertDescription>
            </Alert>
          )}
          {error && <p className="text-sm text-destructive">{error}</p>}
        </div>
      )}

      <DialogFooter>
        <Button variant="ghost" onClick={() => onDone(false)} disabled={busy !== null}>
          {t("Annuler")}
        </Button>
      </DialogFooter>
    </>
  )
}

/**
 * New login at the identity provider, in its own window: the action under way
 * goes on afterwards. When the browser blocks the window, the provider opens
 * in this page and the user does the action again.
 */
function SsoStepUp({
  name,
  disabled,
  onOk,
  onSessionGone,
}: {
  name?: string
  disabled: boolean
  onOk: (session: unknown) => void
  onSessionGone: (e: unknown) => boolean
}) {
  const provider = name || t("le fournisseur d'identité")
  const [state, setState] = React.useState<"idle" | "waiting" | "blocked">("idle")
  const [error, setError] = React.useState<string | null>(null)
  const latest = React.useRef({ onOk, onSessionGone })
  React.useEffect(() => {
    latest.current = { onOk, onSessionGone }
  })

  React.useEffect(() => {
    if (state !== "waiting") return
    return onSsoDone((code) => {
      setState("idle")
      if (code !== "ok") return setError(ssoMessage(code))
      // Only the server knows: the message of the other window proves nothing.
      api.get("/auth/session").then(
        (s) => (s.elevatedUntil ? latest.current.onOk(s) : setError(ssoMessage(""))),
        (e) => setError(errorMessage(e)),
      )
    })
  }, [state])

  const start = async (ownWindow: boolean) => {
    setError(null)
    // Opened during the click, else the browser blocks it; the address comes after.
    const win = ownWindow ? window.open("", "leazone-sso", "popup,width=520,height=720") : null
    if (ownWindow && !win) return setState("blocked")
    setState("waiting")
    try {
      const next = ownWindow ? "" : window.location.pathname + window.location.search
      const { url } = await api.post("/auth/step-up/sso", { body: { next } })
      ;(win ?? window).location.href = url
    } catch (e) {
      win?.close()
      setState("idle")
      if (!latest.current.onSessionGone(e)) setError(errorMessage(e))
    }
  }

  return (
    <div className="space-y-2">
      {state === "blocked" ? (
        <>
          <p className="text-sm">{t("Votre navigateur a bloqué la fenêtre. Continuez dans cette page : vous devrez ensuite refaire l'action.")}</p>
          <Button className="w-full" onClick={() => void start(false)}>
            <ExternalLink /> {t("Continuer dans cette page")}
          </Button>
        </>
      ) : (
        <Button className="h-auto min-h-9 w-full whitespace-normal" onClick={() => void start(true)} disabled={disabled}>
          {state === "waiting" ? <Loader2 className="animate-spin" /> : <ExternalLink />}
          {state === "waiting" ? t("Ouvrir à nouveau la fenêtre") : t("Se reconnecter avec {name}", { name: provider })}
        </Button>
      )}
      {state === "waiting" && (
        <p className="text-xs text-muted-foreground" role="status">
          {t("Terminez la connexion dans la fenêtre ouverte. Cette page continue toute seule.")}
        </p>
      )}
      {error && <p className="text-sm text-destructive">{error}</p>}
    </div>
  )
}
