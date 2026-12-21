import * as React from "react"
import { Loader2, Network, Server } from "lucide-react"
import { api, isApiError, ProblemType } from "@/api/client"
import { AuthShell } from "@/components/auth-shell"
import { Field } from "@/components/form-field"
import { RestartWait } from "@/components/restart-wait"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Textarea } from "@/components/ui/textarea"
import { useCooldown } from "@/hooks/use-cooldown"
import { useApplySession, useSession } from "@/hooks/use-session"
import { errorMessage, fieldError } from "@/lib/errors"
import { t, tr } from "@/lib/i18n"

/** First start: create the admin account, or join a cluster (session state setup_required / cluster_syncing). */
export default function SetupPage() {
  const session = useSession()
  const [joined, setJoined] = React.useState(false)

  // A node that joined a cluster waits for the accounts of the primary.
  const syncing = session.data?.state === "cluster_syncing"
  React.useEffect(() => {
    if (!syncing) return
    const t = window.setInterval(() => void session.refetch(), 3000)
    return () => window.clearInterval(t)
  }, [syncing, session])

  if (joined) {
    return (
      <AuthShell>
        <Card>
          <CardContent>
            <RestartWait message={t("Ce serveur rejoint le cluster, puis récupère la configuration du premier nœud.")} />
          </CardContent>
        </Card>
      </AuthShell>
    )
  }

  if (syncing) {
    return (
      <AuthShell>
        <Card data-testid="cluster-syncing">
          <CardHeader>
            <CardTitle className="text-xl">{t("Synchronisation…")}</CardTitle>
            <CardDescription>
              {t("Ce serveur est dans un cluster. Il attend la configuration et les comptes du premier nœud.")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-sm text-muted-foreground">
            <div className="flex items-center gap-2">
              <Loader2 className="size-4 animate-spin" /> {t("En attente du premier nœud…")}
            </div>
            <p>
              {tr(
                <>
                  Si rien ne bouge après une minute : vérifiez que les deux serveurs se joignent sur le port TCP 7443, et
                  regardez les journaux (<code>docker logs leazone</code>) sur les deux nœuds.
                </>,
                <>
                  If nothing happens after a minute: check that the two servers can reach each other on TCP port 7443, and look
                  at the logs (<code>docker logs leazone</code>) on both nodes.
                </>,
              )}
            </p>
          </CardContent>
        </Card>
      </AuthShell>
    )
  }

  return <SetupForms onJoined={() => setJoined(true)} />
}

function SetupForms({ onJoined }: { onJoined: () => void }) {
  const applySession = useApplySession()
  const cooldown = useCooldown()
  const [code, setCode] = React.useState("")
  const [username, setUsername] = React.useState("admin")
  const [password, setPassword] = React.useState("")
  const [confirm, setConfirm] = React.useState("")
  const [joinCode, setJoinCode] = React.useState("")
  const [nodeName, setNodeName] = React.useState("")
  const [busy, setBusy] = React.useState(false)
  const [error, setError] = React.useState<unknown>(null)
  const [local, setLocal] = React.useState<Record<string, string>>({})

  const handle = (e: unknown) => {
    if (isApiError(e, ProblemType.rateLimited)) cooldown.start(e.retryAfter ?? 60)
    setError(e)
  }

  const createAdmin = async (e: React.FormEvent) => {
    e.preventDefault()
    const errs: Record<string, string> = {}
    if (password.length < 12) errs.password = t("Au moins 12 caractères.")
    else if (password !== confirm) errs.confirm = t("Les deux mots de passe sont différents.")
    setLocal(errs)
    if (Object.keys(errs).length) return
    setBusy(true)
    setError(null)
    try {
      applySession(await api.post("/setup/admin", { body: { code, username: username.trim(), password } }))
    } catch (err) {
      handle(err)
    } finally {
      setBusy(false)
    }
  }

  const join = async (e: React.FormEvent) => {
    e.preventDefault()
    setLocal({})
    setBusy(true)
    setError(null)
    try {
      await api.post("/setup/join", { body: { code, joinCode: joinCode.trim(), nodeName: nodeName.trim() } })
      onJoined()
    } catch (err) {
      handle(err)
    } finally {
      setBusy(false)
    }
  }

  const locked = cooldown.remaining > 0
  const general = !!error && !fieldError(error, "code") && !fieldError(error, "username") && !fieldError(error, "password") && !fieldError(error, "joinCode")

  return (
    <AuthShell wide>
      <Card>
        <CardHeader>
          <CardTitle className="text-xl">{t("Bienvenue dans Leazone")}</CardTitle>
          <CardDescription>{t("Premier démarrage : créez le compte administrateur, ou ajoutez ce serveur à un cluster.")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          {locked && (
            <Alert variant="destructive">
              <AlertDescription>{t("Trop de tentatives, réessayez dans {n} s.", { n: cooldown.remaining })}</AlertDescription>
            </Alert>
          )}
          <Field
            label={t("Code d'installation")}
            htmlFor="setup-code"
            help={tr(
              <>
                Affiché dans les journaux du serveur : <code>docker logs leazone</code> (ou{" "}
                <code>docker exec leazone /leazone admin setup-code</code>).
              </>,
              <>
                Shown in the server logs: <code>docker logs leazone</code> (or{" "}
                <code>docker exec leazone /leazone admin setup-code</code>).
              </>,
            )}
            error={fieldError(error, "code")}
          >
            <Input
              id="setup-code"
              autoFocus
              required
              autoComplete="off"
              autoCapitalize="characters"
              spellCheck={false}
              placeholder="XXXX-XXXX-XXXX"
              className="font-mono"
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
          </Field>

          <Tabs defaultValue="admin">
            <TabsList className="w-full">
              <TabsTrigger value="admin">
                <Server /> {t("Nouveau serveur")}
              </TabsTrigger>
              <TabsTrigger value="join">
                <Network /> {t("Rejoindre un cluster")}
              </TabsTrigger>
            </TabsList>

            <TabsContent value="admin">
              <form onSubmit={createAdmin} className="space-y-4 pt-4" data-testid="setup-admin">
                <Field label={t("Identifiant")} htmlFor="setup-user" error={fieldError(error, "username")}>
                  <Input
                    id="setup-user"
                    autoComplete="username"
                    autoCapitalize="none"
                    spellCheck={false}
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                  />
                </Field>
                <Field
                  label={t("Mot de passe")}
                  htmlFor="setup-pw"
                  help={t("Au moins 12 caractères. Une phrase facile à retenir est une bonne idée.")}
                  error={local.password ?? fieldError(error, "password")}
                >
                  <Input
                    id="setup-pw"
                    type="password"
                    autoComplete="new-password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </Field>
                <Field label={t("Confirmer le mot de passe")} htmlFor="setup-pw2" error={local.confirm}>
                  <Input
                    id="setup-pw2"
                    type="password"
                    autoComplete="new-password"
                    required
                    value={confirm}
                    onChange={(e) => setConfirm(e.target.value)}
                  />
                </Field>
                <p className="text-sm text-muted-foreground">
                  {t("Ensuite, Leazone vous demandera d'ajouter une passkey ou une application TOTP (double authentification).")}
                </p>
                {general && <p className="text-sm text-destructive">{errorMessage(error)}</p>}
                <Button type="submit" className="w-full" disabled={busy || locked}>
                  {busy && <Loader2 className="animate-spin" />}
                  {t("Créer le compte administrateur")}
                </Button>
              </form>
            </TabsContent>

            <TabsContent value="join">
              <form onSubmit={join} className="space-y-4 pt-4" data-testid="setup-join">
                <p className="text-sm text-muted-foreground">
                  {tr(
                    <>
                      Sur le premier serveur : <strong>Cluster &gt; Créer un cluster</strong>, puis copiez le code d'adhésion
                      ici. Ce serveur récupère ensuite toute la configuration et les comptes du premier.
                    </>,
                    <>
                      On the first server: <strong>Cluster &gt; Create a cluster</strong>, then copy the join code here. This
                      server then gets the whole configuration and the accounts of the first one.
                    </>,
                  )}
                </p>
                <Field label={t("Code d'adhésion")} htmlFor="setup-join-code" error={fieldError(error, "joinCode")}>
                  <Textarea
                    id="setup-join-code"
                    required
                    rows={4}
                    spellCheck={false}
                    placeholder="lzj1-…"
                    className="font-mono text-xs break-all"
                    value={joinCode}
                    onChange={(e) => setJoinCode(e.target.value)}
                  />
                </Field>
                <Field label={t("Nom de ce nœud")} htmlFor="setup-node" help={t("Facultatif. Par défaut : le nom de l'hôte.")}>
                  <Input id="setup-node" spellCheck={false} value={nodeName} onChange={(e) => setNodeName(e.target.value)} />
                </Field>
                {general && <p className="text-sm text-destructive">{errorMessage(error)}</p>}
                <Button type="submit" className="w-full" disabled={busy || locked}>
                  {busy && <Loader2 className="animate-spin" />}
                  {t("Rejoindre le cluster")}
                </Button>
              </form>
            </TabsContent>
          </Tabs>
        </CardContent>
      </Card>
    </AuthShell>
  )
}
