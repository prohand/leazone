import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { CheckCircle2, Circle, Loader2, Lock, Save, ShieldCheck, XCircle } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { AcmeStatus, AcmeView } from "@/api/types"
import { BlockSpinner } from "@/components/spinner"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { LoadError } from "@/components/form-field"
import { useUnsavedChanges } from "@/components/unsaved-changes"
import { fieldError } from "@/lib/errors"
import { formatDateTime } from "@/lib/format"
import { t } from "@/lib/i18n"
import { useSyncedForm } from "@/lib/synced-form"
import { serverText } from "@/lib/server-text"

const STEPS: { code: NonNullable<AcmeStatus["step"]>; title: string }[] = [
  { code: "account", title: t("Connexion au compte Let's Encrypt") },
  { code: "order", title: t("Commande du certificat") },
  { code: "dns", title: t("Enregistrement DNS du défi posé") },
  { code: "propagation", title: t("Attente de la publication DNS") },
  { code: "validation", title: t("Vérification par Let's Encrypt") },
  { code: "issue", title: t("Signature du certificat") },
]

const WAITS = [
  { value: 0, label: t("Automatique") },
  { value: 60, label: "1 min" },
  { value: 180, label: "3 min" },
  { value: 300, label: "5 min" },
  { value: 600, label: "10 min" },
  { value: 1200, label: "20 min" },
  { value: 1800, label: "30 min" },
]

type Form = {
  provider: string
  zone: string
  names: string
  directory: "production" | "staging" | "custom"
  customDirectory: string
  maxWait: number
  credentials: Record<string, string>
}

function formFrom(v: AcmeView): Form {
  const s = v.settings ?? {}
  const dir = s.directory ?? v.production ?? ""
  return {
    provider: s.provider || "",
    zone: s.zone ?? "",
    names: (s.names?.length ? s.names : [window.location.hostname]).join("\n"),
    directory: dir === v.production ? "production" : dir === v.staging ? "staging" : "custom",
    customDirectory: dir !== v.production && dir !== v.staging ? dir : "",
    maxWait: s.maxWait ?? 0,
    credentials: { ...(s.params ?? {}) },
  }
}

/** Comparable state of the form (an emptied field is the same as an absent one). */
const formState = (f: Form) =>
  JSON.stringify({ ...f, credentials: Object.entries(f.credentials).filter(([, v]) => v !== "").sort() })

export function AcmeCard() {
  const acme = useQuery({
    queryKey: qk.acme,
    queryFn: () => api.get("/settings/tls/acme"),
    // Follow the progress while a request runs.
    refetchInterval: (q) => (q.state.data?.status?.running ? 2000 : false),
  })
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ShieldCheck className="size-5" /> Let's Encrypt
        </CardTitle>
        <CardDescription>
          {t("Certificat reconnu par tous les navigateurs, obtenu avec le défi DNS : Leazone pose un enregistrement TXT chez votre fournisseur DNS. Le serveur n'a pas besoin d'être joignable depuis Internet. Renouvellement automatique 30 jours avant l'échéance.")}
        </CardDescription>
      </CardHeader>
      {acme.isPending ? (
        <CardContent>
          <BlockSpinner />
        </CardContent>
      ) : acme.isLoadingError ? (
        <CardContent>
          <LoadError error={acme.error} onRetry={() => void acme.refetch()} retrying={acme.isFetching} />
        </CardContent>
      ) : (
        <AcmeForm view={acme.data} />
      )}
    </Card>
  )
}

function AcmeForm({ view }: { view: AcmeView }) {
  const qc = useQueryClient()
  const [form, setForm] = useSyncedForm(formFrom(view))
  useUnsavedChanges(!view.fileManaged && formState(form) !== formState(formFrom(view)))
  const set = (patch: Partial<Form>) => setForm((f) => ({ ...f, ...patch }))
  const providers = view.providers ?? []
  const provider = providers.find((p) => p.name === form.provider)
  const savedProvider = view.settings?.provider ?? ""
  const keepSecrets = !!view.settings?.credentialsSaved && savedProvider === form.provider
  const status = view.status ?? {}
  const running = !!status.running

  // A request that ends: show the result and reload the certificate.
  const wasRunning = React.useRef(running)
  React.useEffect(() => {
    if (wasRunning.current && !running) {
      if (status.lastError) {
        toast.error(t("Certificat Let's Encrypt non obtenu"), { description: serverText(status.lastError) })
      } else {
        toast.success(t("Certificat Let's Encrypt obtenu."), {
          description: t("Rechargez la page pour utiliser le nouveau certificat."),
        })
      }
      void qc.invalidateQueries({ queryKey: qk.tls })
      void qc.invalidateQueries({ queryKey: qk.systemInfo })
    }
    wasRunning.current = running
  }, [running, status.lastError, qc])

  const body = () => ({
    provider: form.provider,
    zone: form.zone.trim(),
    names: form.names
      .split(/[\s,;]+/)
      .map((n) => n.trim())
      .filter(Boolean),
    directory:
      form.directory === "production"
        ? view.production
        : form.directory === "staging"
          ? view.staging
          : form.customDirectory.trim(),
    maxWait: form.maxWait,
    credentials: Object.fromEntries(
      (provider?.fields ?? []).map((f) => [f.name ?? "", (form.credentials[f.name ?? ""] ?? "").trim()]),
    ),
  })

  const save = useMutation({
    mutationFn: () => api.put("/settings/tls/acme", { body: body() }),
    onSuccess: (v) => {
      qc.setQueryData(qk.acme, v)
      // Secrets are never shown again.
      setForm(formFrom(v))
    },
  })

  const issue = useMutation({
    mutationFn: async () => {
      // Save first (what is on screen is what is used).
      const saved = await api.put("/settings/tls/acme", { body: body() })
      qc.setQueryData(qk.acme, saved)
      setForm(formFrom(saved))
      return api.post("/settings/tls/acme/issue")
    },
    onSuccess: (v) => {
      qc.setQueryData(qk.acme, v)
      wasRunning.current = true
      toast.info(t("Demande envoyée à Let's Encrypt."), {
        description: form.provider === "csc" ? t("CSC publie lentement : comptez jusqu'à 1 heure par nom.") : t("Comptez 1 à 5 minutes."),
      })
    },
  })

  if (view.fileManaged) {
    return (
      <CardContent>
        <Alert>
          <Lock />
          <AlertDescription>
            {t("Le certificat est fourni par fichier dans /data/tls. Retirez ces fichiers et redémarrez Leazone pour utiliser Let's Encrypt.")}
          </AlertDescription>
        </Alert>
      </CardContent>
    )
  }

  const err = save.error ?? issue.error
  const busy = save.isPending || issue.isPending || running

  return (
    <>
      <CardContent className="space-y-6">
        <div className="grid gap-4 md:grid-cols-2">
          <div className="space-y-2">
            <Label htmlFor="acme-provider">{t("Fournisseur DNS de la zone publique")}</Label>
            <Select value={form.provider} onValueChange={(v) => set({ provider: v, credentials: {} })} disabled={busy}>
              <SelectTrigger id="acme-provider" className="w-full">
                <SelectValue placeholder={t("Choisir un fournisseur")} />
              </SelectTrigger>
              <SelectContent>
                {providers.map((p) => (
                  <SelectItem key={p.name} value={p.name ?? ""}>
                    {serverText(p.title)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {provider?.help && <p className="text-xs text-muted-foreground">{serverText(provider.help)}</p>}
            {fieldError(err, "provider") && <p className="text-sm text-destructive">{fieldError(err, "provider")}</p>}
          </div>
          <div className="space-y-2">
            <Label htmlFor="acme-zone">{t("Zone DNS")}</Label>
            <Input
              id="acme-zone"
              placeholder={t("exemple.fr")}
              value={form.zone}
              disabled={busy}
              onChange={(e) => set({ zone: e.target.value })}
            />
            <p className="text-xs text-muted-foreground">{t("Le domaine géré chez le fournisseur (ex. exemple.fr).")}</p>
            {fieldError(err, "zone") && <p className="text-sm text-destructive">{fieldError(err, "zone")}</p>}
          </div>
        </div>

        {provider && (provider.fields?.length ?? 0) > 0 && (
          <div className="grid gap-4 md:grid-cols-2">
            {provider.fields!.map((f) => {
              const name = f.name ?? ""
              const id = `acme-cred-${name}`
              const error = fieldError(err, `credentials.${name}`)
              return (
                <div key={name} className="space-y-2">
                  <Label htmlFor={id}>{serverText(f.title)}</Label>
                  {f.choices?.length ? (
                    <Select
                      value={form.credentials[name] ?? ""}
                      onValueChange={(v) => set({ credentials: { ...form.credentials, [name]: v } })}
                      disabled={busy}
                    >
                      <SelectTrigger id={id} className="w-full">
                        <SelectValue placeholder={t("Choisir")} />
                      </SelectTrigger>
                      <SelectContent>
                        {f.choices.map((c) => (
                          <SelectItem key={c} value={c}>
                            {c}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  ) : (
                    <Input
                      id={id}
                      type={f.secret ? "password" : "text"}
                      autoComplete="off"
                      spellCheck={false}
                      className="font-mono"
                      disabled={busy}
                      placeholder={f.secret && keepSecrets ? t("Enregistré : laisser vide pour le garder") : ""}
                      value={form.credentials[name] ?? ""}
                      onChange={(e) => set({ credentials: { ...form.credentials, [name]: e.target.value } })}
                    />
                  )}
                  {error && <p className="text-sm text-destructive">{error}</p>}
                </div>
              )
            })}
          </div>
        )}

        <div className="grid gap-4 *:min-w-0 md:grid-cols-2">
          <div className="space-y-2">
            <Label htmlFor="acme-names">{t("Noms du certificat")}</Label>
            <Textarea
              id="acme-names"
              rows={3}
              spellCheck={false}
              className="font-mono text-sm"
              placeholder={t("dhcpdns01.exemple.fr")}
              value={form.names}
              disabled={busy}
              onChange={(e) => set({ names: e.target.value })}
            />
            <p className="text-xs text-muted-foreground">
              {t("Un nom par ligne, tous dans la zone (« *.exemple.fr » accepté). En haute disponibilité : le nom commun (IP virtuelle) et, si besoin, celui de chaque nœud ; le certificat est copié sur l'autre nœud.")}
            </p>
            {fieldError(err, "names") && <p className="text-sm text-destructive">{fieldError(err, "names")}</p>}
          </div>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="acme-directory">{t("Annuaire")}</Label>
              <Select
                value={form.directory}
                onValueChange={(v) => set({ directory: v as Form["directory"] })}
                disabled={busy}
              >
                <SelectTrigger id="acme-directory" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="production">Let's Encrypt</SelectItem>
                  <SelectItem value="staging">{t("Let's Encrypt « staging » (essai, certificat non reconnu)")}</SelectItem>
                  <SelectItem value="custom">{t("Autre annuaire ACME")}</SelectItem>
                </SelectContent>
              </Select>
              {form.directory === "custom" && (
                <Input
                  aria-label={t("Adresse de l'annuaire ACME")}
                  placeholder="https://…/directory"
                  value={form.customDirectory}
                  disabled={busy}
                  onChange={(e) => set({ customDirectory: e.target.value })}
                />
              )}
              {fieldError(err, "directory") && (
                <p className="text-sm text-destructive">{fieldError(err, "directory")}</p>
              )}
            </div>
            <div className="space-y-2">
              <Label htmlFor="acme-wait">{t("Attente maximale de la publication DNS")}</Label>
              <Select value={String(form.maxWait)} onValueChange={(v) => set({ maxWait: Number(v) })} disabled={busy}>
                <SelectTrigger id="acme-wait" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {WAITS.map((w) => (
                    <SelectItem key={w.value} value={String(w.value)}>
                      {w.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-xs text-muted-foreground">
                {t("Leazone vérifie lui-même que l'enregistrement est publié (port 53 sortant) : c'est un maximum.")}{" "}
                {t("Automatique : 3 min, ou 20 min avec CSC.")}
              </p>
            </div>
          </div>
        </div>

        <Progress status={status} />
      </CardContent>
      <CardFooter className="flex-wrap justify-end gap-2 border-t pt-6">
        <Button
          variant="outline"
          onClick={() => {
            issue.reset()
            save.mutate(undefined, { onSuccess: () => toast.success(t("Réglages enregistrés.")) })
          }}
          disabled={busy || !form.provider}
        >
          {save.isPending && !issue.isPending ? <Loader2 className="animate-spin" /> : <Save />}
          {t("Enregistrer")}
        </Button>
        <Button
          onClick={() => {
            save.reset()
            issue.mutate()
          }}
          disabled={busy || !form.provider}
        >
          {issue.isPending || running ? <Loader2 className="animate-spin" /> : <ShieldCheck />}
          {t("Obtenir le certificat")}
        </Button>
      </CardFooter>
    </>
  )
}

function useNow(active: boolean) {
  const [now, setNow] = React.useState(() => Date.now())
  React.useEffect(() => {
    if (!active) return
    const t = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(t)
  }, [active])
  return now
}

function Progress({ status }: { status: AcmeStatus }) {
  const running = !!status.running
  const failed = !running && !!status.lastError
  const now = useNow(running && !!status.stepUntil)
  if (!running && !status.lastAttempt) return null
  const current = STEPS.findIndex((s) => s.code === status.step)
  const left = status.stepUntil ? Math.max(0, Math.round((new Date(status.stepUntil).getTime() - now) / 1000)) : null

  return (
    <div className="space-y-3 rounded-md border p-4">
      <p className="text-sm font-medium">
        {running ? t("Demande en cours") : failed ? t("Dernière demande en échec") : t("Dernière demande réussie")}
        {!running && status.lastAttempt && (
          <span className="font-normal text-muted-foreground"> · {formatDateTime(status.lastAttempt)}</span>
        )}
      </p>
      {(running || failed) && (
        <ol className="space-y-1.5 text-sm">
          {STEPS.map((s, i) => {
            const done = i < current
            const here = i === current
            return (
              <li key={s.code} className="flex items-start gap-2">
                {done ? (
                  <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-success" />
                ) : here && running ? (
                  <Loader2 className="mt-0.5 size-4 shrink-0 animate-spin" />
                ) : here && failed ? (
                  <XCircle className="mt-0.5 size-4 shrink-0 text-destructive" />
                ) : (
                  <Circle className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                )}
                <span className={done || here ? "" : "text-muted-foreground"}>
                  {s.title}
                  {here && status.stepInfo && <span className="text-muted-foreground"> · {serverText(status.stepInfo)}</span>}
                  {here && running && left !== null && left > 0 && (
                    <span className="text-muted-foreground"> {t("· encore {n} s au plus", { n: left })}</span>
                  )}
                </span>
              </li>
            )
          })}
        </ol>
      )}
      {failed && <p className="text-sm break-words text-destructive">{serverText(status.lastError)}</p>}
      {status.lastSuccess && (
        <p className="text-xs text-muted-foreground">{t("Dernier certificat obtenu le {d}.", { d: formatDateTime(status.lastSuccess) })}</p>
      )}
    </div>
  )
}
