import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Loader2, RotateCcw, Server, Settings } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { generalSettingsQuery, qk } from "@/api/queries"
import type { GeneralSettings } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { Field, LoadError } from "@/components/form-field"
import { RestartOverlay } from "@/components/restart-wait"
import { BlockSpinner } from "@/components/spinner"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { useUnsavedChanges } from "@/components/unsaved-changes"
import { fieldError, toastError } from "@/lib/errors"
import { t, tr } from "@/lib/i18n"
import { isIPOrCidr, isWideNetwork, lines } from "@/lib/net"
import { useSyncedForm } from "@/lib/synced-form"
import { UpdateCard } from "./update-card"

/** Help text of a setting set by an environment variable or leazone.yaml. */
export function fixedHelp(s: GeneralSettings | undefined, name: string): string | undefined {
  const src = s?.fixed?.[name]
  return src ? t("Réglé par {src} : modifiable seulement à cet endroit.", { src }) : undefined
}

type Form = { publicUrl: string; trustedProxies: string; logLevel: string }

function toForm(s: GeneralSettings): Form {
  return { publicUrl: s.publicUrl ?? "", trustedProxies: (s.trustedProxies ?? []).join("\n"), logLevel: s.logLevel || "info" }
}

export function GeneralTab() {
  const settings = useQuery(generalSettingsQuery)
  if (settings.isPending) return <BlockSpinner />
  if (settings.isLoadingError) return <LoadError error={settings.error} onRetry={() => void settings.refetch()} retrying={settings.isFetching} />
  return (
    <div className="space-y-6">
      <SharedCard settings={settings.data} />
      <NodeCard settings={settings.data} />
      <UpdateCard settings={settings.data} />
    </div>
  )
}

function SharedCard({ settings }: { settings: GeneralSettings }) {
  const qc = useQueryClient()
  const [form, setForm] = useSyncedForm(toForm(settings))
  const [errors, setErrors] = React.useState<Record<string, string>>({})

  const save = useMutation({
    mutationFn: (body: { publicUrl?: string; trustedProxies?: string[]; logLevel?: "debug" | "info" | "warn" | "error" }) =>
      api.put("/settings/general", { body }),
    meta: { silent: true },
    onSuccess: (s) => {
      qc.setQueryData(qk.generalSettings, s)
      setForm(toForm(s))
      // The public URL changes the passkey checks.
      void qc.invalidateQueries({ queryKey: qk.systemInfo })
      toast.success(t("Paramètres enregistrés."))
    },
    onError: (e) => {
      setErrors({
        publicUrl: fieldError(e, "publicUrl") ?? "",
        trustedProxies: fieldError(e, "trustedProxies") ?? "",
        logLevel: fieldError(e, "logLevel") ?? "",
      })
      toastError(e)
    },
  })

  const fixedUrl = fixedHelp(settings, "publicUrl")
  const fixedProxies = fixedHelp(settings, "trustedProxies")
  const fixedLog = fixedHelp(settings, "logLevel")
  const dirty = JSON.stringify(form) !== JSON.stringify(toForm(settings))
  useUnsavedChanges(dirty)

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const errs: Record<string, string> = {}
    const url = form.publicUrl.trim()
    if (url && !/^https:\/\/[^/\s]+\/?$/.test(url)) errs.publicUrl = t("Format attendu : https://leazone.mondomaine.lan")
    const proxies = form.trustedProxies
      .split(/[\r\n,]+/)
      .map((l) => l.trim())
      .filter(Boolean)
    const bad = proxies.filter((p) => !isIPOrCidr(p))
    if (bad.length) errs.trustedProxies = t("Adresse non valide : {list}", { list: bad.join(", ") })
    setErrors(errs)
    if (Object.keys(errs).length) return
    save.mutate({
      ...(fixedUrl ? {} : { publicUrl: url }),
      ...(fixedProxies ? {} : { trustedProxies: proxies }),
      ...(fixedLog ? {} : { logLevel: form.logLevel as "debug" | "info" | "warn" | "error" }),
    })
  }

  // Each machine of these networks may write the address it wants in the logs and escape the limits by address.
  const wide = lines(form.trustedProxies.replaceAll(",", "\n")).filter(isWideNetwork)

  return (
    <form onSubmit={submit} noValidate>
      <Card data-testid="general-settings">
        <CardHeader>
          <CardTitle icon={Settings}>{t("Général")}</CardTitle>
          <CardDescription>{t("Communs à tous les nœuds d'un cluster. Appliqués tout de suite, sans redémarrage.")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <Field
            label={t("Adresse publique de l'interface")}
            htmlFor="gen-url"
            help={
              fixedUrl ??
              t("L'adresse tapée dans le navigateur, avec un nom de domaine (ex : https://leazone.mondomaine.lan). Nécessaire pour les passkeys, surtout derrière un reverse proxy. Vide : l'adresse utilisée par le navigateur.")
            }
            error={errors.publicUrl || undefined}
          >
            <Input
              id="gen-url"
              placeholder={t("https://leazone.mondomaine.lan")}
              spellCheck={false}
              disabled={!!fixedUrl}
              value={form.publicUrl}
              onChange={(e) => setForm({ ...form, publicUrl: e.target.value })}
            />
          </Field>
          <Field
            label={t("Reverse proxies de confiance")}
            htmlFor="gen-proxies"
            help={
              fixedProxies ??
              t("Une IP ou un réseau par ligne (ex : 127.0.0.1 si nginx tourne sur ce serveur). Seuls ces proxies peuvent donner l'IP du client (X-Forwarded-For). Vide : aucun.")
            }
            error={errors.trustedProxies || undefined}
          >
            <Textarea
              id="gen-proxies"
              rows={3}
              spellCheck={false}
              className="font-mono text-sm"
              disabled={!!fixedProxies}
              value={form.trustedProxies}
              onChange={(e) => setForm({ ...form, trustedProxies: e.target.value })}
            />
            {wide.length > 0 && (
              <p role="alert" className="text-sm text-warning" data-testid="wide-proxies">
                {t("{list} : chaque appareil de ce réseau peut se faire passer pour une autre adresse. Indiquez seulement l'IP du proxy.", { list: wide.join(", ") })}
              </p>
            )}
          </Field>
          <Field label={t("Niveau des journaux")} help={fixedLog ?? t("« Débogage » est très bavard : seulement pour chercher un problème.")} error={errors.logLevel || undefined}>
            <Select value={form.logLevel} onValueChange={(v) => setForm({ ...form, logLevel: v })} disabled={!!fixedLog}>
              <SelectTrigger className="w-56" aria-label={t("Niveau des journaux")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="error">{t("Erreurs seulement")}</SelectItem>
                <SelectItem value="warn">{t("Avertissements")}</SelectItem>
                <SelectItem value="info">{t("Normal")}</SelectItem>
                <SelectItem value="debug">{t("Débogage")}</SelectItem>
              </SelectContent>
            </Select>
          </Field>
        </CardContent>
        <CardFooter className="justify-end gap-2">
          <Button
            type="button"
            variant="outline"
            disabled={!dirty || save.isPending}
            onClick={() => {
              setForm(toForm(settings))
              setErrors({})
            }}
          >
            {t("Annuler")}
          </Button>
          <Button type="submit" disabled={!dirty || save.isPending}>
            {save.isPending && <Loader2 className="animate-spin" />}
            {t("Enregistrer")}
          </Button>
        </CardFooter>
      </Card>
    </form>
  )
}

/** The listen address as the form shows it: ":8443" -> "8443". */
function listenField(v: string): string {
  return v.startsWith(":") ? v.slice(1) : v
}

/** Port of a listen address ("192.168.1.2:9443" -> "9443"). */
function portOf(v: string): string {
  const m = /:(\d+)$/.exec(v.trim())
  return m ? m[1] : /^\d+$/.test(v.trim()) ? v.trim() : ""
}

function NodeCard({ settings }: { settings: GeneralSettings }) {
  const [listen, setListen] = React.useState(listenField(settings.httpListen))
  const [error, setError] = React.useState<string | undefined>()
  const [confirm, setConfirm] = React.useState<"listen" | "restart" | null>(null)
  const [restarting, setRestarting] = React.useState<{ nextUrl?: string } | null>(null)
  const fixed = fixedHelp(settings, "httpListen")
  const dirty = listen.trim() !== listenField(settings.httpListen)
  // Not while restarting: the page then moves to the new address on its own.
  useUnsavedChanges(dirty && !restarting)

  const saveListen = async () => {
    try {
      await api.put("/settings/node", { body: { httpListen: listen.trim() } })
    } catch (e) {
      setError(fieldError(e, "httpListen"))
      toastError(e)
      throw e
    }
    // Direct access on the old port: the interface moves to the new one.
    const oldPort = portOf(settings.httpListen)
    const newPort = portOf(listen)
    const here = window.location.port || "443"
    let nextUrl: string | undefined
    if (newPort && newPort !== oldPort && here === oldPort) {
      nextUrl = `https://${window.location.hostname}:${newPort}/settings?tab=general`
    }
    setRestarting({ nextUrl })
  }

  const restart = async () => {
    try {
      await api.post("/system/restart")
    } catch (e) {
      toastError(e)
      throw e
    }
    setRestarting({})
  }

  return (
    <>
      <Card data-testid="node-settings">
        <CardHeader>
          <CardTitle icon={Server}>{t("Ce serveur ({name})", { name: settings.nodeName })}</CardTitle>
          <CardDescription>{t("Réglages de ce nœud seulement. Leazone redémarre pour les appliquer (quelques secondes de coupure DNS et DHCP).")}</CardDescription>
        </CardHeader>
        <CardContent>
          <Field
            label={t("Port de l'interface web")}
            htmlFor="node-listen"
            help={
              fixed ??
              t("Un port (8443 : toutes les adresses de l'hôte), ou une adresse et un port (ex : 127.0.0.1:8443 si seul nginx doit joindre Leazone).")
            }
            error={error}
          >
            <Input
              id="node-listen"
              className="w-64 font-mono"
              spellCheck={false}
              disabled={!!fixed}
              value={listen}
              onChange={(e) => {
                setListen(e.target.value)
                setError(undefined)
              }}
            />
          </Field>
        </CardContent>
        <CardFooter className="flex-wrap justify-between gap-2">
          <Button type="button" variant="outline" onClick={() => setConfirm("restart")}>
            <RotateCcw /> {t("Redémarrer Leazone")}
          </Button>
          <Button type="button" disabled={!dirty || !!fixed || !listen.trim()} onClick={() => setConfirm("listen")}>
            {t("Enregistrer et redémarrer")}
          </Button>
        </CardFooter>
      </Card>
      <ConfirmDialog
        open={confirm === "listen"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={t("Changer le port de l'interface ?")}
        description={
          tr(
            <>
              Leazone redémarre et l'interface répond ensuite sur <strong>{listen.trim()}</strong>. Vérifiez que ce port est ouvert
              dans le pare-feu. En cas d'erreur : <code>LEAZONE_HTTP_LISTEN</code> dans le compose reprend la main.
            </>,
            <>
              Leazone restarts, then the interface answers on <strong>{listen.trim()}</strong>. Check that this port is open in the
              firewall. If something goes wrong, <code>LEAZONE_HTTP_LISTEN</code> in the compose file takes over.
            </>,
          )
        }
        confirmLabel={t("Enregistrer et redémarrer")}
        onConfirm={saveListen}
      />
      <ConfirmDialog
        open={confirm === "restart"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={t("Redémarrer Leazone ?")}
        description={t("Le DNS et le DHCP de ce serveur s'arrêtent quelques secondes.")}
        confirmLabel={t("Redémarrer")}
        onConfirm={restart}
      />
      {restarting && <RestartOverlay nextUrl={restarting.nextUrl} />}
    </>
  )
}
