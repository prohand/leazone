import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Loader2, Network } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { dhcp6Query, interfacesQuery, qk } from "@/api/queries"
import type { Dhcp6Settings } from "@/api/types"
import { Field, LoadError } from "@/components/form-field"
import { WriteGuard } from "@/components/read-only"
import { StatusDot } from "@/components/status-dot"
import { useUnsavedChanges } from "@/components/unsaved-changes"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Switch } from "@/components/ui/switch"
import { usePermissions } from "@/hooks/use-cluster"
import { fieldError, formError } from "@/lib/errors"
import { formatRelative } from "@/lib/format"
import { countLabel, fmtInt } from "@/lib/dhcp"
import { t, tr } from "@/lib/i18n"
import { useSyncedForm } from "@/lib/synced-form"
import { serverText } from "@/lib/server-text"

/** "a, b c" -> ["a", "b", "c"] */
const splitList = (v: string) => v.split(/[\s,;]+/).filter(Boolean)

type Form = {
  enabled: boolean
  interfaces: string[]
  dnsServers: string
  domains: string
  refreshHours: string
  relays: string
}

const toForm = (s: Dhcp6Settings): Form => ({
  enabled: s.enabled,
  interfaces: s.interfaces,
  dnsServers: s.dnsServers.join(", "),
  domains: s.domains.join(", "),
  refreshHours: String(s.refreshHours),
  relays: (s.relays ?? []).join(", "),
})

/**
 * DHCPv6 service: interfaces served, DNS servers and search list. Without an
 * IPv6 scope (see Dhcp6Scopes) no address is given: SLAAC does that.
 */
export function Dhcp6Card() {
  const qc = useQueryClient()
  const perms = usePermissions()
  const canEdit = perms.can("config.write")
  const view = useQuery(dhcp6Query)
  const ifaces = useQuery(interfacesQuery)
  const [form, setForm] = useSyncedForm<Form>(view.data && toForm(view.data.settings))
  const dirty = !!form && !!view.data && JSON.stringify(form) !== JSON.stringify(toForm(view.data.settings))
  useUnsavedChanges(dirty)

  const save = useMutation({
    mutationFn: (f: Form) =>
      api.put("/dhcp/v6", {
        body: {
          enabled: f.enabled,
          interfaces: f.interfaces,
          dnsServers: splitList(f.dnsServers),
          domains: splitList(f.domains),
          refreshHours: Number(f.refreshHours) || 0,
          relays: splitList(f.relays),
        },
      }),
    onSuccess: (v) => {
      qc.setQueryData(qk.dhcp6, v)
      setForm(toForm(v.settings))
      toast.success(v.settings.enabled ? t("DHCPv6 enregistré et actif.") : t("DHCPv6 enregistré (désactivé)."))
    },
  })

  if (view.isLoadingError)
    return (
      <Card className="mt-6" data-testid="dhcp6-card">
        <CardHeader>
          <CardTitle icon={Network}>IPv6 (DHCPv6)</CardTitle>
        </CardHeader>
        <CardContent>
          <LoadError error={view.error} onRetry={() => void view.refetch()} retrying={view.isFetching} />
        </CardContent>
      </Card>
    )
  if (!form || !view.data) return null
  const st = view.data.status
  const names = new Set([
    ...(ifaces.data?.items ?? []).filter((i) => i.type !== "loopback" && i.present !== false).map((i) => i.name ?? ""),
    ...form.interfaces,
  ])
  names.delete("")
  const toggleIface = (n: string, on: boolean) =>
    setForm({
      ...form,
      interfaces: on ? [...form.interfaces, n] : form.interfaces.filter((x) => x !== n),
    })
  const err = (k: string) => fieldError(save.error, k)
  const ifState = new Map((st.interfaces ?? []).map((i) => [i.name, i]))

  return (
    <Card className="mt-6" data-testid="dhcp6-card">
      <CardHeader>
        <CardTitle icon={Network}>IPv6 (DHCPv6)</CardTitle>
        <CardDescription>
          {t(
            "Leazone donne aux appareils les serveurs DNS et le domaine de recherche en IPv6. Le routeur doit mettre le drapeau « O » (other config) dans ses annonces (RA). Sans étendue IPv6 ci-dessous, les appareils choisissent leur adresse eux-mêmes (SLAAC).",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {st.enabled && (
          <div className="space-y-1 rounded-md border p-3 text-sm">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <span className="flex items-center gap-2">
                <StatusDot tone={st.listening ? "ok" : "error"} />
                {st.listening ? t("Écoute sur le port UDP {p}", { p: st.port }) : t("N'écoute pas")}
              </span>
              <span>{countLabel(st.answered, t("réponse"), t("réponses"))}</span>
              {st.assigned > 0 && <span>{t("Réponses avec adresse : {n}", { n: fmtInt.format(st.assigned) })}</span>}
              {st.stateful > 0 && (
                <span
                  className="text-muted-foreground"
                  title={t("Solicit, Request… : aucune étendue IPv6 pour ce réseau, ou client servi par l'autre nœud")}
                >
                  {countLabel(st.stateful, t("demande d'adresse ignorée"), t("demandes d'adresse ignorées"))}
                </span>
              )}
              <span className="text-muted-foreground">
                {t("Dernière demande : {d}", { d: st.lastRequest ? formatRelative(st.lastRequest) : t("aucune") })}
              </span>
            </div>
            {st.error && <p className="text-destructive">{serverText(st.error)}</p>}
            {(st.interfaces ?? [])
              .filter((i) => i.error)
              .map((i) => (
                <p key={i.name} className="text-destructive">
                  {tr(`${i.name} : ${i.error}`, `${i.name}: ${serverText(i.error)}`)}
                </p>
              ))}
          </div>
        )}
        <fieldset disabled={!canEdit || save.isPending} className="space-y-5">
          <label className="flex items-center gap-3">
            <Switch checked={form.enabled} onCheckedChange={(v) => setForm({ ...form, enabled: v })} />
            <span className="text-sm font-medium">{t("Activer le DHCPv6")}</span>
          </label>
          <Field label={t("Interfaces servies")} error={err("interfaces")}>
            <div className="flex flex-wrap gap-x-5 gap-y-2">
              {[...names].sort().map((n) => {
                const s = ifState.get(n)
                return (
                  <label key={n} className="flex items-center gap-2 text-sm">
                    <Checkbox checked={form.interfaces.includes(n)} onCheckedChange={(v) => toggleIface(n, v === true)} />
                    <span className="font-mono">{n}</span>
                    {s && st.enabled && <StatusDot tone={s.joined ? "ok" : "error"} />}
                  </label>
                )
              })}
              {names.size === 0 && <span className="text-sm text-muted-foreground">{t("Aucune interface.")}</span>}
            </div>
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field
              label={t("Serveurs DNS")}
              htmlFor="dhcp6-dns"
              help={t("Adresses IPv6 séparées par des virgules. Vide : les adresses IPv6 de ce serveur sur l'interface.")}
              error={err("dnsServers")}
            >
              <Input
                id="dhcp6-dns"
                value={form.dnsServers}
                placeholder="fd00::53"
                onChange={(e) => setForm({ ...form, dnsServers: e.target.value })}
              />
            </Field>
            <Field label={t("Domaines de recherche")} htmlFor="dhcp6-domains" help={t("Séparés par des virgules.")} error={err("domains")}>
              <Input
                id="dhcp6-domains"
                value={form.domains}
                placeholder="maison.lan"
                onChange={(e) => setForm({ ...form, domains: e.target.value })}
              />
            </Field>
            <Field
              label={t("Rafraîchissement (heures)")}
              htmlFor="dhcp6-refresh"
              help={t("Délai avant que les clients redemandent ces informations.")}
              error={err("refreshHours")}
            >
              <Input
                id="dhcp6-refresh"
                type="number"
                min={1}
                max={168}
                value={form.refreshHours}
                onChange={(e) => setForm({ ...form, refreshHours: e.target.value })}
              />
            </Field>
            <Field
              label={t("Relais autorisés (facultatif)")}
              htmlFor="dhcp6-relays"
              help={t("Adresses IPv6 de vos relais DHCPv6, séparées par des virgules. Tous les autres sont alors ignorés. Nécessaire pour un relais qui n'est ni sur un réseau de l'hôte, ni dans celui d'une étendue.")}
              error={err("relays")}
            >
              <Input
                id="dhcp6-relays"
                value={form.relays}
                placeholder="fd00:0:0:20::1"
                onChange={(e) => setForm({ ...form, relays: e.target.value })}
              />
            </Field>
          </div>
        </fieldset>
        {formError(save.error, ["interfaces", "dnsServers", "domains", "refreshHours", "relays"]) && (
          <p className="text-sm text-destructive">{formError(save.error, ["interfaces", "dnsServers", "domains", "refreshHours", "relays"])}</p>
        )}
        {canEdit && (
          <WriteGuard>
            <div className="flex justify-end gap-2">
              <Button variant="outline" disabled={!dirty || save.isPending} onClick={() => setForm(toForm(view.data.settings))}>
                {t("Annuler")}
              </Button>
              <Button disabled={!dirty || save.isPending} onClick={() => save.mutate(form)}>
                {save.isPending && <Loader2 className="animate-spin" />}
                {t("Enregistrer")}
              </Button>
            </div>
          </WriteGuard>
        )}
      </CardContent>
    </Card>
  )
}
