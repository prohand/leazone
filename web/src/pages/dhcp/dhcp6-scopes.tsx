import * as React from "react"
import { Link, useNavigate } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { BookmarkCheck, Loader2, MoreHorizontal, Network, Pencil, Plus, Timer, Trash2, TriangleAlert } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { dhcp6Query, qk, scopes6Query } from "@/api/queries"
import type { Scope6, Scope6Input } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { SwitchRow, UsageBar } from "@/components/dhcp"
import { Field, FormError, LoadError } from "@/components/form-field"
import { WriteGuard } from "@/components/read-only"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { useUndoToast } from "@/components/undo-toast"
import { usePermissions } from "@/hooks/use-cluster"
import { activeLeasesLabel, fmtInt, ownDdnsDomain } from "@/lib/dhcp"
import { fieldError, formError } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { isIPv6 } from "@/lib/net"

const splitList = (v: string) => v.split(/[\s,;]+/).filter(Boolean)

const inputOf = (s: Scope6, patch: Partial<Scope6Input> = {}): Scope6Input => ({
  name: s.name,
  enabled: s.enabled,
  network: s.network,
  rangeStart: s.rangeStart,
  rangeEnd: s.rangeEnd,
  exclusions: s.exclusions,
  preferredLifetime: s.preferredLifetime,
  validLifetime: s.validLifetime,
  dnsServers: s.dnsServers,
  domain: s.domain,
  rapidCommit: s.rapidCommit,
  ddnsEnabled: s.ddnsEnabled,
  ddnsDomain: s.ddnsDomain,
  ...patch,
})

/** IPv6 scopes (DHCPv6 with address assignment), under the DHCPv6 service. */
export function Dhcp6Scopes() {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const perms = usePermissions()
  const canEdit = perms.can("config.write")
  const list = useQuery(scopes6Query)
  const service = useQuery(dhcp6Query)
  const [editing, setEditing] = React.useState<{ scope: Scope6 | null } | null>(null)
  const [deleting, setDeleting] = React.useState<Scope6 | null>(null)
  const [disabling, setDisabling] = React.useState<Scope6 | null>(null)

  const refresh = () => qc.invalidateQueries({ queryKey: qk.dhcp })
  const toggle = useMutation({
    // From the current state on the server, like the IPv4 scopes.
    mutationFn: async (v: { s: Scope6; enabled: boolean }) => {
      const params = { id: v.s.id }
      const fresh = await api.get("/dhcp/v6/scopes/{id}", { params })
      return api.put("/dhcp/v6/scopes/{id}", { params, body: inputOf(fresh, { enabled: v.enabled }) })
    },
    onSettled: refresh,
  })
  const undoToast = useUndoToast()
  const remove = useMutation({
    mutationFn: (id: string) => api.deleteTracked("/dhcp/v6/scopes/{id}", { params: { id } }),
    onSuccess: (entry) => {
      undoToast(t("Étendue IPv6 supprimée."), entry)
      void refresh()
    },
  })

  const settings = service.data?.settings
  /** Why the clients of the scope get nothing, "" when all is well. */
  const problem = (s: Scope6) => {
    if (!s.enabled || !settings) return ""
    if (!settings.enabled) return t("Le DHCPv6 est désactivé ci-dessus : cette étendue ne donne aucune adresse.")
    if (s.interface && !settings.interfaces.includes(s.interface))
      return t("L'interface {i} n'est pas cochée ci-dessus : ses clients ne reçoivent rien.", { i: s.interface })
    if (!s.interface) return t("Ce nœud n'a pas d'adresse dans ce réseau : seuls les clients d'un relais DHCPv6 sont servis.")
    return ""
  }
  const items = list.data?.items ?? []

  return (
    <Card className="mt-6" data-testid="dhcp6-scopes">
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
        <div className="min-w-60 flex-1 space-y-1.5">
          <CardTitle icon={Network}>{t("Étendues IPv6 (DHCPv6 avec adresses)")}</CardTitle>
          <CardDescription>
            {t(
              "Leazone donne lui-même les adresses IPv6 d'une plage. Le routeur doit mettre le drapeau « M » (managed) dans ses annonces (RA). Android ne sait pas demander d'adresse en DHCPv6 : gardez le SLAAC pour lui.",
            )}
          </CardDescription>
        </div>
        {perms.allowed("config.write") && (
          <WriteGuard>
            <Button variant="outline" onClick={() => setEditing({ scope: null })}>
              <Plus /> {t("Nouvelle étendue IPv6")}
            </Button>
          </WriteGuard>
        )}
      </CardHeader>
      <CardContent>
        {list.isError && !list.data ? (
          <LoadError error={list.error} onRetry={() => void list.refetch()} retrying={list.isFetching} />
        ) : items.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            {list.isPending ? t("Chargement…") : t("Aucune étendue IPv6 : les appareils choisissent leur adresse eux-mêmes (SLAAC).")}
          </p>
        ) : (
          <ul className="divide-y">
            {items.map((s) => {
              const pb = problem(s)
              return (
                <li key={s.id} className="flex items-start gap-3 py-3 first:pt-0 last:pb-0" data-testid="scope6">
                  <div className="grid min-w-0 flex-1 gap-x-6 gap-y-2 sm:grid-cols-[1fr_auto]">
                    <div className="min-w-0">
                      <p className="truncate font-medium">{s.name}</p>
                      <p className="font-mono text-xs break-all text-muted-foreground">{s.network}</p>
                      <p className="font-mono text-xs break-all text-muted-foreground">
                        {s.rangeStart} – {s.rangeEnd}
                      </p>
                    </div>
                    <Link
                      to={`/dhcp/leases?v=6&scope=${encodeURIComponent(s.id)}`}
                      className="w-full space-y-1 rounded-md hover:bg-muted/60 sm:w-40"
                      title={t("Voir les baux")}
                    >
                      <UsageBar percent={s.size > 0 ? (s.used * 100) / s.size : 0} label={t("Remplissage de {n}", { n: s.name })} />
                      <span className="flex justify-between gap-2 text-xs tabular-nums text-muted-foreground">
                        <span>{activeLeasesLabel(s.activeLeases)}</span>
                        <span>
                          {fmtInt.format(s.used)} / {fmtInt.format(s.size)}
                        </span>
                      </span>
                    </Link>
                    {pb && (
                      <p className="flex items-start gap-1.5 text-xs text-warning sm:col-span-2">
                        <TriangleAlert className="mt-px size-3.5 shrink-0" aria-hidden />
                        <span>{pb}</span>
                      </p>
                    )}
                  </div>
                  <Switch
                    className="mt-1"
                    checked={s.enabled}
                    disabled={!canEdit || (toggle.isPending && toggle.variables?.s.id === s.id)}
                    onCheckedChange={(v) => (v ? toggle.mutate({ s, enabled: true }) : setDisabling(s))}
                    aria-label={t("Étendue {n} activée", { n: s.name })}
                  />
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button variant="ghost" size="icon-sm" aria-label={t("Actions pour {ip}", { ip: s.name })}>
                        <MoreHorizontal />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end" className="w-52">
                      {canEdit && (
                        <DropdownMenuItem onSelect={() => setEditing({ scope: s })}>
                          <Pencil /> {t("Modifier")}
                        </DropdownMenuItem>
                      )}
                      <DropdownMenuItem onSelect={() => navigate(`/dhcp/leases?v=6&scope=${encodeURIComponent(s.id)}`)}>
                        <Timer /> {t("Voir les baux")}
                      </DropdownMenuItem>
                      <DropdownMenuItem onSelect={() => navigate("/dhcp/reservations#ipv6")}>
                        <BookmarkCheck /> {t("Réservations IPv6")}
                      </DropdownMenuItem>
                      {canEdit && (
                        <>
                          <DropdownMenuSeparator />
                          <DropdownMenuItem variant="destructive" onSelect={() => setDeleting(s)}>
                            <Trash2 /> {t("Supprimer")}
                          </DropdownMenuItem>
                        </>
                      )}
                    </DropdownMenuContent>
                  </DropdownMenu>
                </li>
              )
            })}
          </ul>
        )}
      </CardContent>

      <Scope6Dialog open={!!editing} onOpenChange={(o) => !o && setEditing(null)} scope={editing?.scope ?? null} />
      {deleting && (
        <ConfirmDialog
          open
          onOpenChange={(o) => !o && setDeleting(null)}
          title={t("Supprimer l'étendue IPv6 « {n} » ?", { n: deleting.name })}
          description={t("Ses réservations et ses baux sont supprimés aussi ({l}). Une confirmation d'identité est demandée.", {
            l: activeLeasesLabel(deleting.activeLeases),
          })}
          confirmLabel={t("Supprimer")}
          destructive
          onConfirm={() => remove.mutateAsync(deleting.id)}
        />
      )}
      {disabling && (
        <ConfirmDialog
          open
          onOpenChange={(o) => !o && setDisabling(null)}
          title={t("Désactiver l'étendue IPv6 « {n} » ?", { n: disabling.name })}
          description={t("Les clients ne pourront plus obtenir ni renouveler d'adresse IPv6 ({l} en ce moment).", {
            l: activeLeasesLabel(disabling.activeLeases),
          })}
          confirmLabel={t("Désactiver")}
          destructive
          onConfirm={() => toggle.mutateAsync({ s: disabling, enabled: false })}
        />
      )}
    </Card>
  )
}

type Form = {
  name: string
  network: string
  rangeStart: string
  rangeEnd: string
  exclusions: string
  preferred: string
  valid: string
  dnsServers: string
  domain: string
  rapidCommit: boolean
  ddnsEnabled: boolean
  ddnsDomain: string
}

/** Lifetimes are typed in hours; an unusual value keeps its decimals. */
const hours = (s: number) => String(Math.round((s / 3600) * 10000) / 10000)
const seconds = (h: string) => Math.round(Number(h.replace(",", ".")) * 3600)

const toForm = (s: Scope6 | null): Form => ({
  name: s?.name ?? "",
  network: s?.network ?? "",
  rangeStart: s?.rangeStart ?? "",
  rangeEnd: s?.rangeEnd ?? "",
  exclusions: (s?.exclusions ?? []).map((r) => (r.start === r.end ? r.start : `${r.start} - ${r.end}`)).join("\n"),
  preferred: hours(s?.preferredLifetime ?? 43200),
  valid: hours(s?.validLifetime ?? 86400),
  dnsServers: (s?.dnsServers ?? []).join(", "),
  domain: s?.domain ?? "",
  rapidCommit: s?.rapidCommit ?? false,
  ddnsEnabled: s?.ddnsEnabled ?? true,
  ddnsDomain: ownDdnsDomain(s ?? {}),
})

const known = (k: string) =>
  /^(name|network|rangeStart|rangeEnd|exclusions(\[\d+\])?|preferredLifetime|validLifetime|dnsServers|domain|ddnsDomain)$/.test(k)

function Scope6Dialog({ open, onOpenChange, scope }: { open: boolean; onOpenChange: (o: boolean) => void; scope: Scope6 | null }) {
  const qc = useQueryClient()
  const [form, setForm] = React.useState<Form>(() => toForm(null))
  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: form })
  const save = useMutation({
    mutationFn: (body: Scope6Input) =>
      scope ? api.put("/dhcp/v6/scopes/{id}", { params: { id: scope.id }, body }) : api.post("/dhcp/v6/scopes", { body }),
    meta: { silent: true },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.dhcp })
      void qc.invalidateQueries({ queryKey: qk.zones })
      toast.success(scope ? t("Étendue IPv6 modifiée.") : t("Étendue IPv6 créée."))
      onOpenChange(false)
    },
  })
  React.useEffect(() => {
    if (!open) return
    setForm(toForm(scope))
    save.reset()
    // Reset only when the dialog opens.
  }, [open])
  const set = (patch: Partial<Form>) => setForm((f) => ({ ...f, ...patch }))
  const err = (k: string) => fieldError(save.error, k)
  const exclusionError = err("exclusions") ?? [...Array(64).keys()].map((i) => err(`exclusions[${i}]`)).find(Boolean)

  // A /64 typed first: propose a range of 4096 addresses.
  const proposeRange = () => {
    const [ip, bits] = form.network.trim().split("/")
    if (form.rangeStart || form.rangeEnd || Number(bits) !== 64 || !isIPv6(ip) || !ip.endsWith("::")) return
    set({ rangeStart: `${ip}1000`, rangeEnd: `${ip}1fff` })
  }

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    save.mutate({
      name: form.name.trim(),
      enabled: scope?.enabled ?? true,
      network: form.network.trim(),
      rangeStart: form.rangeStart.trim(),
      rangeEnd: form.rangeEnd.trim(),
      exclusions: form.exclusions
        .split(/[\n,;]+/)
        .map((l) => l.trim())
        .filter(Boolean)
        .map((l) => {
          const [start, end] = l.split(/\s*[-–]\s*/)
          return { start, end: end || start }
        }),
      // 0 would mean "default" for the server: a value it refuses instead.
      preferredLifetime: seconds(form.preferred) || 1,
      validLifetime: seconds(form.valid) || 1,
      dnsServers: splitList(form.dnsServers),
      domain: form.domain.trim(),
      rapidCommit: form.rapidCommit,
      ddnsEnabled: form.ddnsEnabled,
      ddnsDomain: form.ddnsDomain.trim(),
    })
  }

  const text = (k: "name" | "network" | "rangeStart" | "rangeEnd" | "domain" | "ddnsDomain" | "dnsServers", placeholder: string, mono = true) => (
    <Input
      id={`s6-${k}`}
      className={mono ? "font-mono" : undefined}
      autoCapitalize="none"
      spellCheck={false}
      value={form[k]}
      placeholder={placeholder}
      onChange={(e) => set({ [k]: e.target.value })}
      onBlur={k === "network" ? proposeRange : undefined}
    />
  )
  return (
    <Dialog open={open} onOpenChange={requestOpenChange}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-xl">
        <form onSubmit={submit} className="space-y-4" noValidate>
          <DialogHeader>
            <DialogTitle>{scope ? t("Modifier l'étendue IPv6") : t("Nouvelle étendue IPv6")}</DialogTitle>
            <DialogDescription>{t("Une plage d'adresses IPv6 que Leazone donne aux clients d'un réseau. Une seule étendue active par réseau.")}</DialogDescription>
          </DialogHeader>
          <Field label={t("Nom")} htmlFor="s6-name" error={err("name")}>
            {text("name", "LAN IPv6", false)}
          </Field>
          <Field
            label={t("Réseau")}
            htmlFor="s6-network"
            error={err("network")}
            help={t("Préfixe annoncé par le routeur, de /64 à /120. Si votre fournisseur change de préfixe, préférez une adresse locale (ULA, fd…).")}
          >
            {text("network", "fd12:3456:789a:20::/64")}
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t("Début de la plage")} htmlFor="s6-rangeStart" error={err("rangeStart")}>
              {text("rangeStart", "fd12:3456:789a:20::1000")}
            </Field>
            <Field label={t("Fin de la plage")} htmlFor="s6-rangeEnd" error={err("rangeEnd")} help={t("65 536 adresses au plus.")}>
              {text("rangeEnd", "fd12:3456:789a:20::1fff")}
            </Field>
          </div>
          <Field
            label={t("Exclusions (facultatif)")}
            htmlFor="s6-exclusions"
            error={exclusionError}
            help={t("Une adresse ou une plage par ligne (début - fin), jamais données.")}
          >
            <Textarea
              id="s6-exclusions"
              rows={2}
              className="font-mono"
              spellCheck={false}
              value={form.exclusions}
              onChange={(e) => set({ exclusions: e.target.value })}
            />
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t("Durée de validité (heures)")} htmlFor="s6-valid" error={err("validLifetime")} help={t("Fin du bail sans renouvellement.")}>
              <Input id="s6-valid" inputMode="decimal" value={form.valid} onChange={(e) => set({ valid: e.target.value })} />
            </Field>
            <Field
              label={t("Durée préférée (heures)")}
              htmlFor="s6-preferred"
              error={err("preferredLifetime")}
              help={t("Les clients renouvellent à la moitié de cette durée.")}
            >
              <Input id="s6-preferred" inputMode="decimal" value={form.preferred} onChange={(e) => set({ preferred: e.target.value })} />
            </Field>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t("Serveurs DNS (facultatif)")} htmlFor="s6-dnsServers" error={err("dnsServers")} help={t("Vide : ceux du DHCPv6 ci-dessus.")}>
              {text("dnsServers", "fd00::53")}
            </Field>
            <Field label={t("Domaine de recherche (facultatif)")} htmlFor="s6-domain" error={err("domain")}>
              {text("domain", "maison.lan")}
            </Field>
          </div>
          <SwitchRow id="s6-ddns" title={t("Enregistrer les noms dans le DNS")} description={t("Un enregistrement AAAA et son inverse (PTR) pour chaque bail.")}>
            <Switch id="s6-ddns" checked={form.ddnsEnabled} onCheckedChange={(v) => set({ ddnsEnabled: v })} />
          </SwitchRow>
          {form.ddnsEnabled && (
            <Field label={t("Domaine des noms")} htmlFor="s6-ddnsDomain" error={err("ddnsDomain")} help={t("Vide : suit le domaine de recherche.")}>
              {text("ddnsDomain", form.domain || "maison.lan")}
            </Field>
          )}
          <SwitchRow
            id="s6-rapid"
            title={t("Attribution rapide (rapid commit)")}
            description={t("Adresse donnée en un seul échange, aux clients qui le demandent. À éviter s'il y a un autre serveur DHCPv6 sur le réseau.")}
          >
            <Switch id="s6-rapid" checked={form.rapidCommit} onCheckedChange={(v) => set({ rapidCommit: v })} />
          </SwitchRow>
          <FormError message={formError(save.error, known)} />
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => requestOpenChange(false)}>
              {t("Annuler")}
            </Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {scope ? t("Enregistrer") : t("Créer")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
