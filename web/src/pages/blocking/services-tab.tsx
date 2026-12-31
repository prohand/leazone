import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Clock, Globe, Info, Loader2, Pencil, Plus, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { blockServicesQuery, qk } from "@/api/queries"
import type { BlockService, SafeSearch, ServiceRule, ServiceRuleInput, ServiceSet, ServiceTargetKind } from "@/api/types"
import { ServiceLogo } from "@/components/site-logo"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { Field, FormError, LoadError } from "@/components/form-field"
import { ReadOnlyNote, WriteGuard } from "@/components/read-only"
import { BlockSpinner } from "@/components/spinner"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { useUndoToast } from "@/components/undo-toast"
import { usePermissions } from "@/hooks/use-cluster"
import { scheduleLabel, targetKindLabel } from "@/lib/blocking"
import { fieldError, formError } from "@/lib/errors"
import { LOCALE } from "@/lib/format"
import { t } from "@/lib/i18n"
import { cn } from "@/lib/utils"
import { serverName } from "@/lib/server-text"
import {
  ScheduleFields,
  TargetFields,
  readSchedule,
  readTarget,
  toScheduleForm,
  toTargetForm,
  useVlanNames,
  type ScheduleForm,
  type TargetForm,
} from "./target-fields"

const categories: { id: BlockService["category"]; label: string }[] = [
  { id: "social", label: t("Réseaux sociaux") },
  { id: "messaging", label: t("Messageries") },
  { id: "video", label: t("Vidéo et musique") },
  { id: "games", label: t("Jeux") },
  { id: "ai", label: t("Assistants IA") },
]

const noSafeSearch: SafeSearch = { google: false, bing: false, duckduckgo: false, youtube: "" }

const toggle = (list: string[], id: string) => (list.includes(id) ? list.filter((x) => x !== id) : [...list, id])

/** "Google, YouTube (strict)": the searches filtered by a rule. */
function safeSearchLabel(s: SafeSearch): string {
  const out: string[] = []
  if (s.google) out.push("Google")
  if (s.bing) out.push("Bing")
  if (s.duckduckgo) out.push("DuckDuckGo")
  if (s.youtube) out.push(s.youtube === "strict" ? t("YouTube (strict)") : t("YouTube (modéré)"))
  return out.join(", ")
}

/** Every service of the catalogue as an on/off button, by category. */
function ServicePicker({
  catalog,
  selected,
  onToggle,
  disabled,
}: {
  catalog: BlockService[]
  selected: string[]
  onToggle: (id: string) => void
  disabled?: boolean
}) {
  const notes = catalog.filter((s) => s.note && selected.includes(s.id))
  return (
    <div className="space-y-4">
      {categories.map((c) => (
        <div key={c.id} role="group" aria-label={c.label} className="space-y-2">
          <p className="text-xs font-medium text-muted-foreground">{c.label}</p>
          <div className="flex flex-wrap gap-2">
            {catalog
              .filter((s) => s.category === c.id)
              .map((s) => {
                const on = selected.includes(s.id)
                return (
                  <Button
                    key={s.id}
                    type="button"
                    size="sm"
                    variant={on ? "destructive" : "outline"}
                    aria-pressed={on}
                    disabled={disabled}
                    title={s.note ? t(s.note) : undefined}
                    onClick={() => onToggle(s.id)}
                  >
                    <ServiceLogo id={s.id} name={s.name} plain={on} /> {serverName(s.name)}
                  </Button>
                )
              })}
          </div>
        </div>
      ))}
      {notes.length > 0 && (
        <ul className="space-y-1 rounded-lg border bg-muted/30 p-3 text-xs text-muted-foreground" aria-live="polite">
          {notes.map((s) => (
            <li key={s.id}>
              <span className="font-medium text-foreground">{serverName(s.name)}</span> · {t(s.note)}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

const engines = [
  { key: "google", label: "Google" },
  { key: "bing", label: "Bing" },
  { key: "duckduckgo", label: "DuckDuckGo" },
] as const

function SafeSearchFields({
  id,
  value,
  onChange,
  disabled,
}: {
  id: string
  value: SafeSearch
  onChange: (s: SafeSearch) => void
  disabled?: boolean
}) {
  return (
    <div className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
      {engines.map((e) => (
        <label key={e.key} className="flex min-h-9 items-center justify-between gap-3 text-sm">
          {e.label}
          <Switch checked={value[e.key]} disabled={disabled} onCheckedChange={(v) => onChange({ ...value, [e.key]: v })} aria-label={e.label} />
        </label>
      ))}
      <div className="flex min-h-9 items-center justify-between gap-3 text-sm">
        <label htmlFor={`${id}-youtube`}>YouTube</label>
        <Select
          value={value.youtube || "off"}
          disabled={disabled}
          onValueChange={(v) => onChange({ ...value, youtube: v === "off" ? "" : (v as SafeSearch["youtube"]) })}
        >
          <SelectTrigger id={`${id}-youtube`} size="sm" className="w-36">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="off">{t("Non filtré")}</SelectItem>
            <SelectItem value="moderate">{t("Modéré")}</SelectItem>
            <SelectItem value="strict">{t("Strict")}</SelectItem>
          </SelectContent>
        </Select>
      </div>
    </div>
  )
}

/** Services blocked in one click and safe search: everywhere, or by target and hours. */
export function ServicesTab() {
  const qc = useQueryClient()
  const perms = usePermissions()
  const canEdit = perms.can("config.write")
  const data = useQuery(blockServicesQuery)
  const vlanNames = useVlanNames()
  const [editing, setEditing] = React.useState<{ rule: ServiceRule | null } | null>(null)
  const [deleting, setDeleting] = React.useState<ServiceRule | null>(null)

  // Each click saves the whole set: shown at once, sent one after the other.
  const global = useMutation({
    scope: { id: "blocking-services" },
    mutationFn: (body: ServiceSet) => api.put("/blocking/services/global", { body }),
    onError: () => void qc.invalidateQueries({ queryKey: qk.blockServices }),
  })
  const setGlobal = (change: (s: ServiceSet) => ServiceSet) => {
    void qc.cancelQueries({ queryKey: qk.blockServices })
    const cur = qc.getQueryData(blockServicesQuery.queryKey)
    if (!cur) return
    const next = change(cur.global)
    qc.setQueryData(blockServicesQuery.queryKey, { ...cur, global: next })
    global.mutate(next)
  }

  const undoToast = useUndoToast()
  const remove = useMutation({
    mutationFn: (id: string) => api.deleteTracked("/blocking/services/rules/{id}", { params: { id } }),
    onSuccess: (entry) => {
      undoToast(t("Règle supprimée."), entry)
      void qc.invalidateQueries({ queryKey: qk.blockServices })
    },
  })

  if (data.isPending) return <BlockSpinner />
  if (data.isLoadingError) return <LoadError error={data.error} onRetry={() => void data.refetch()} retrying={data.isFetching} />

  const { catalog, global: everywhere, rules } = data.data
  const names = new Map(catalog.map((s) => [s.id, serverName(s.name)]))
  const label = (r: ServiceRule) => {
    if (r.targetKind === "all") return t("Tous les appareils")
    if (r.targetKind !== "vlan") return r.target ?? ""
    const name = vlanNames.get(r.target ?? "")
    return `VLAN ${r.target}${name ? ` · ${name}` : ""}`
  }
  const sorted = [...rules].sort((a, b) => label(a).localeCompare(label(b), LOCALE, { numeric: true }))

  return (
    <div className="space-y-6">
      <Card className="gap-4">
        <CardHeader>
          <CardTitle icon={Globe}>{t("Partout, à toute heure")}</CardTitle>
          <CardDescription>
            {t("Un clic bloque le service pour tous les appareils, un second clic le rouvre. Pour une partie du réseau ou certaines heures, ajoutez une règle plus bas.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          {perms.allowed("config.write") && <ReadOnlyNote />}
          <ServicePicker
            catalog={catalog}
            selected={everywhere.services}
            disabled={!canEdit}
            onToggle={(id) => setGlobal((s) => ({ ...s, services: toggle(s.services, id) }))}
          />
          <div className="space-y-3 border-t pt-4">
            <div>
              <p className="text-sm font-medium">{t("Recherche sécurisée")}</p>
              <p className="text-xs text-muted-foreground">
                {t("Impose la version filtrée du moteur, sans réglage possible sur l'appareil. Les autres moteurs de recherche ne sont pas filtrés.")}
              </p>
            </div>
            <SafeSearchFields
              id="svc-global"
              value={everywhere.safeSearch}
              disabled={!canEdit}
              onChange={(safeSearch) => setGlobal((s) => ({ ...s, safeSearch }))}
            />
          </div>
        </CardContent>
      </Card>

      <div className="space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-1">
            <h3 className="font-semibold">{t("Par réseau ou par horaire")}</h3>
            <p className="flex max-w-2xl items-start gap-2 text-sm text-muted-foreground">
              <Info className="mt-0.5 size-4 shrink-0" />
              {t("Les règles s'ajoutent entre elles. La liste blanche et la pause gardent la priorité, ainsi qu'une cible « Ne pas bloquer » plus précise (onglet Où bloquer).")}
            </p>
          </div>
          {perms.allowed("config.write") && (
            <WriteGuard>
              <Button onClick={() => setEditing({ rule: null })} data-shortcut="new" aria-keyshortcuts="n">
                <Plus /> {t("Ajouter une règle")}
              </Button>
            </WriteGuard>
          )}
        </div>
        {sorted.length === 0 ? (
          <p className="rounded-lg border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
            {t("Aucune règle. Exemple : TikTok bloqué pour le VLAN des enfants de 21 h à 7 h.")}
          </p>
        ) : (
          <div className="rounded-lg border">
            <Table stacked>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className="text-xs text-muted-foreground">{t("Cible")}</TableHead>
                  <TableHead className="text-xs text-muted-foreground">{t("Services bloqués")}</TableHead>
                  <TableHead className="text-xs text-muted-foreground">{t("Recherche sécurisée")}</TableHead>
                  <TableHead className="text-xs text-muted-foreground">{t("Horaires")}</TableHead>
                  <TableHead className="w-0" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {sorted.map((r) => (
                  <TableRow key={r.id} className={cn(!r.enabled && "text-muted-foreground")} data-testid="service-rule">
                    <TableCell label={t("Cible")}>
                      <div className="flex flex-wrap items-center gap-2">
                        {r.targetKind !== "all" && r.targetKind !== "vlan" && <Badge variant="secondary">{targetKindLabel[r.targetKind]}</Badge>}
                        <span className="font-medium">{label(r)}</span>
                        {!r.enabled && <Badge variant="outline">{t("Désactivée")}</Badge>}
                      </div>
                      {r.comment && <p className="text-xs text-muted-foreground">{r.comment}</p>}
                    </TableCell>
                    <TableCell label={t("Services bloqués")} className="whitespace-normal">
                      {r.services.map((id) => names.get(id) ?? id).join(", ") || "—"}
                    </TableCell>
                    <TableCell label={t("Recherche sécurisée")} className="whitespace-normal">
                      {safeSearchLabel(r.safeSearch) || "—"}
                    </TableCell>
                    <TableCell label={t("Horaires")}>
                      <span className="inline-flex items-center gap-1.5">
                        {r.schedule && <Clock className="size-3.5 shrink-0 text-muted-foreground" />}
                        {scheduleLabel(r.schedule)}
                      </span>
                    </TableCell>
                    <TableCell>
                      {canEdit && (
                        <div className="flex justify-end gap-1">
                          <Button variant="ghost" size="icon-sm" aria-label={t("Modifier {name}", { name: label(r) })} onClick={() => setEditing({ rule: r })}>
                            <Pencil />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            className="text-muted-foreground hover:text-destructive"
                            aria-label={t("Supprimer {name}", { name: label(r) })}
                            onClick={() => setDeleting(r)}
                          >
                            <Trash2 />
                          </Button>
                        </div>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </div>

      <p className="flex items-start gap-2 text-xs text-muted-foreground">
        <Info className="mt-0.5 size-3.5 shrink-0" />
        {t(
          "Seul le DNS de Leazone est filtré : un appareil qui utilise un VPN, le relais privé iCloud ou le DNS sécurisé de son navigateur y échappe. Une application déjà ouverte peut continuer quelques minutes.",
        )}
      </p>

      <RuleDialog open={!!editing} onOpenChange={(o) => !o && setEditing(null)} rule={editing?.rule ?? null} catalog={catalog} />
      {deleting && (
        <ConfirmDialog
          open={!!deleting}
          onOpenChange={(o) => !o && setDeleting(null)}
          title={t("Supprimer la règle pour {name} ?", { name: label(deleting) })}
          description={t("Les services de cette règle ne seront plus bloqués, sauf par une autre règle.")}
          confirmLabel={t("Supprimer")}
          destructive
          onConfirm={() => remove.mutateAsync(deleting.id)}
        />
      )}
    </div>
  )
}

type Form = TargetForm<ServiceTargetKind> & ScheduleForm & ServiceSet & { enabled: boolean; comment: string }

const toForm = (r: ServiceRule | null): Form => ({
  ...toTargetForm(r?.targetKind ?? "vlan", r?.target ?? ""),
  ...toScheduleForm(r?.schedule),
  services: r?.services ?? [],
  safeSearch: r?.safeSearch ?? noSafeSearch,
  enabled: r?.enabled ?? true,
  comment: r?.comment ?? "",
})

function RuleDialog({
  open,
  onOpenChange,
  rule,
  catalog,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  rule: ServiceRule | null
  catalog: BlockService[]
}) {
  const qc = useQueryClient()
  const [form, setForm] = React.useState<Form>(() => toForm(null))
  const [local, setLocal] = React.useState<Record<string, string>>({})

  const save = useMutation({
    mutationFn: (body: ServiceRuleInput) =>
      rule ? api.put("/blocking/services/rules/{id}", { params: { id: rule.id }, body }) : api.post("/blocking/services/rules", { body }),
    meta: { silent: true },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.blockServices })
      toast.success(rule ? t("Règle modifiée.") : t("Règle ajoutée."))
      onOpenChange(false)
    },
  })

  React.useEffect(() => {
    if (open) {
      setForm(toForm(rule))
      setLocal({})
      save.reset()
    }
    // Reset only when the dialog opens.
  }, [open])

  const set = (patch: Partial<Form>) => {
    setForm((f) => ({ ...f, ...patch }))
    setLocal({})
    if (save.isError) save.reset()
  }
  const err = (k: string) => local[k] ?? fieldError(save.error, k)

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const errs: Record<string, string> = {}
    const target = readTarget(form, errs)
    const schedule = readSchedule(form, errs)
    if (form.services.length === 0 && !safeSearchLabel(form.safeSearch)) errs.services = t("Choisissez au moins un service ou une recherche sécurisée.")
    setLocal(errs)
    if (Object.keys(errs).length) return
    save.mutate({
      targetKind: form.targetKind,
      target,
      enabled: form.enabled,
      services: form.services,
      safeSearch: form.safeSearch,
      schedule,
      comment: form.comment.trim(),
    })
  }

  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: form })
  return (
    <Dialog open={open} onOpenChange={requestOpenChange}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-2xl">
        <form onSubmit={submit} className="space-y-4" noValidate>
          <DialogHeader>
            <DialogTitle>{rule ? t("Modifier la règle") : t("Bloquer des services")}</DialogTitle>
            <DialogDescription>{t("Choisissez pour qui, quoi et quand.")}</DialogDescription>
          </DialogHeader>
          <TargetFields form={form} set={set} error={err("target")} withAll />
          <Field label={t("Services bloqués")} error={err("services")}>
            <div>
              <ServicePicker
                catalog={catalog}
                selected={form.services}
                onToggle={(id) => set({ services: toggle(form.services, id) })}
              />
            </div>
          </Field>
          <Field label={t("Recherche sécurisée")} error={err("safeSearch.youtube")}>
            <div>
              <SafeSearchFields id="svc-rule" value={form.safeSearch} onChange={(safeSearch) => set({ safeSearch })} />
            </div>
          </Field>
          <ScheduleFields form={form} set={set} err={err} after={t("Hors de ces heures, la règle ne compte pas.")} />
          <Field label={t("Commentaire (facultatif)")} htmlFor="svc-comment" error={err("comment")}>
            <Input id="svc-comment" maxLength={200} value={form.comment} onChange={(e) => set({ comment: e.target.value })} />
          </Field>
          <label className="flex items-center justify-between gap-3 text-sm font-medium">
            {t("Règle active")}
            <Switch checked={form.enabled} onCheckedChange={(enabled) => set({ enabled })} aria-label={t("Règle active")} />
          </label>
          <FormError
            message={formError(save.error, ["target", "services", "safeSearch.youtube", "comment", "schedule.days", "schedule.from", "schedule.to"])}
          />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => requestOpenChange(false)}>
              {t("Annuler")}
            </Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {rule ? t("Enregistrer") : t("Ajouter")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
