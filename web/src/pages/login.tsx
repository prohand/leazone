import * as React from "react"
import { useQuery } from "@tanstack/react-query"
import { Fingerprint, Loader2, LogIn } from "lucide-react"
import { useSearchParams } from "react-router"
import { api, isApiError, ProblemType } from "@/api/client"
import { systemInfoQuery } from "@/api/queries"
import { AuthShell } from "@/components/auth-shell"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Separator } from "@/components/ui/separator"
import { useCooldown } from "@/hooks/use-cooldown"
import { useApplySession } from "@/hooks/use-session"
import { errorMessage } from "@/lib/errors"
import { safeNext } from "@/lib/safe-next"
import { ssoMessage } from "@/lib/sso"
import { authenticate, webauthnSupported } from "@/lib/webauthn"
import { t } from "@/lib/i18n"
import { serverText } from "@/lib/server-text"

export default function LoginPage() {
  const info = useQuery(systemInfoQuery)
  const applySession = useApplySession()
  const cooldown = useCooldown()
  const [username, setUsername] = React.useState("")
  const [password, setPassword] = React.useState("")
  const [params] = useSearchParams()
  const [busy, setBusy] = React.useState<"password" | "passkey" | "sso" | null>(null)
  const [error, setError] = React.useState<string | null>(null)
  // Refused by the identity provider or after it (?sso=<code>), until another try.
  const [ssoError, setSsoError] = React.useState(() => (params.get("sso") ? ssoMessage(params.get("sso")!) : null))

  const handleError = (e: unknown, badCredentials: string) => {
    if (isApiError(e, ProblemType.rateLimited)) {
      cooldown.start(e.retryAfter ?? 60)
      setError(null)
    } else if (isApiError(e) && e.status === 401) {
      setError(badCredentials)
    } else {
      setError(errorMessage(e))
    }
  }

  const loginPassword = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy("password")
    setError(null)
    setSsoError(null)
    try {
      applySession(await api.post("/auth/login", { body: { username: username.trim(), password } }))
    } catch (err) {
      setPassword("")
      handleError(err, t("Identifiant ou mot de passe incorrect."))
    } finally {
      setBusy(null)
    }
  }

  const loginPasskey = async () => {
    setBusy("passkey")
    setError(null)
    setSsoError(null)
    try {
      const begin = await api.post("/auth/passkey/begin")
      const body = await authenticate(begin)
      applySession(await api.post("/auth/passkey/finish", { body }))
    } catch (err) {
      handleError(err, t("Passkey non reconnue."))
    } finally {
      setBusy(null)
    }
  }

  const loginSso = async () => {
    setBusy("sso")
    setError(null)
    setSsoError(null)
    try {
      const { url } = await api.post("/auth/sso/begin", { body: { next: safeNext(params.get("next")) } })
      // The button stays busy: the page of the provider opens.
      window.location.assign(url)
    } catch (err) {
      handleError(err, errorMessage(err))
      setBusy(null)
    }
  }
  // Back to this page with the "back" button of the browser: ready again.
  React.useEffect(() => {
    const ready = (e: PageTransitionEvent) => e.persisted && setBusy(null)
    window.addEventListener("pageshow", ready)
    return () => window.removeEventListener("pageshow", ready)
  }, [])

  const passkeyBlocker = !webauthnSupported()
    ? t("Ce navigateur ne gère pas les passkeys.")
    : info.data && !info.data.passkeysAvailable
      ? serverText(info.data.passkeysUnavailableReason) || t("Les passkeys ne sont pas disponibles avec cette adresse.")
      : null

  const locked = cooldown.remaining > 0

  return (
    <AuthShell>
      <Card>
        <CardHeader>
          <CardTitle className="text-xl">{t("Connexion")}</CardTitle>
          <CardDescription>{t("Connectez-vous pour gérer votre serveur.")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-5">
          {locked && (
            <Alert variant="destructive">
              <AlertDescription>{t("Trop de tentatives, réessayez dans {n} s.", { n: cooldown.remaining })}</AlertDescription>
            </Alert>
          )}
          {ssoError && (
            <Alert variant="destructive">
              <AlertDescription>{ssoError}</AlertDescription>
            </Alert>
          )}
          <form onSubmit={loginPassword} className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="username">{t("Identifiant")}</Label>
              <Input
                id="username"
                autoComplete="username webauthn"
                autoCapitalize="none"
                spellCheck={false}
                autoFocus
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="password">{t("Mot de passe")}</Label>
              <Input
                id="password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
            <Button type="submit" className="w-full" disabled={busy !== null || locked}>
              {busy === "password" && <Loader2 className="animate-spin" />}
              {t("Se connecter")}
            </Button>
          </form>

          <div className="flex items-center gap-3 text-xs text-muted-foreground">
            <Separator className="flex-1" /> {t("ou")} <Separator className="flex-1" />
          </div>

          <div className="space-y-2">
            <Button
              type="button"
              variant="outline"
              className="w-full"
              onClick={loginPasskey}
              disabled={busy !== null || locked || !!passkeyBlocker}
            >
              {busy === "passkey" ? <Loader2 className="animate-spin" /> : <Fingerprint />}
              {t("Se connecter avec une passkey")}
            </Button>
            {passkeyBlocker && <p className="text-center text-xs text-muted-foreground">{passkeyBlocker}</p>}
            {info.data?.sso && (
              <>
                <Button
                  type="button"
                  variant="outline"
                  className="h-auto min-h-9 w-full whitespace-normal"
                  onClick={loginSso}
                  disabled={busy !== null || locked || !info.data.sso.available}
                  data-testid="login-sso"
                >
                  {busy === "sso" ? <Loader2 className="animate-spin" /> : <LogIn />}
                  {t("Se connecter avec {name}", { name: info.data.sso.name })}
                </Button>
                {!info.data.sso.available && (
                  <p className="text-center text-xs break-words text-muted-foreground">{serverText(info.data.sso.unavailableReason)}</p>
                )}
              </>
            )}
          </div>
        </CardContent>
      </Card>
    </AuthShell>
  )
}
