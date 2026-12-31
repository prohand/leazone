import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { CalendarClock, Eraser, Loader2, Settings2, TriangleAlert } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { logSettingsQuery, logStatusQuery, qk } from "@/api/queries"
import type { LogSettings } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { Field, FormError } from "@/components/form-field"
import { WriteGuard } from "@/components/read-only"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Skeleton } from "@/components/ui/skeleton"
import { Switch } from "@/components/ui/switch"
import { usePermissions } from "@/hooks/use-cluster"
import { fieldError, formError } from "@/lib/errors"
import { formatDateTime } from "@/lib/format"
import { t } from "@/lib/i18n"
import { fmtInt, formatMb } from "@/lib/logs"
import { cn } from "@/lib/utils"

/** "Conservation": size and content of this node's log database, settings, purge. */
export function RetentionCard() {
  const qc = useQueryClient()
  const perms = usePermissions()
  const status = useQuery(logStatusQuery)
  const settings = useQuery(logSettingsQuery)
  const [editing, setEditing] = React.useState(false)
  const [purging, setPurging] = React.useState(false)
  const s = status.data
  const cfg = settings.data
  const dropped = s?.dropped ?? 0

  const purge = useMutation({
    mutationFn: () => api.post("/logs/purge"),
    onSuccess: (st) => {
      if (st) qc.setQueryData(qk.logStatus, st)
      void qc.invalidateQueries({ queryKey: qk.logs })
      toast.success(t("Journaux DNS et DHCP de ce nœud vidés."))
    },
  })

  const fig = (label: string, value: React.ReactNode, hint?: React.ReactNode, tone?: "warning") => (
    <div className="min-w-0">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className={cn("mt-0.5 text-lg font-semibold tracking-tight", tone === "warning" && "text-warning")}>{value}</dd>
      {hint && <dd className={cn("text-xs", tone === "warning" ? "text-warning" : "text-muted-foreground")}>{hint}</dd>}
    </div>
  )

  return (
    <Card className="mb-4 gap-4" data-testid="retention-card">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1.5">
          <CardTitle icon={CalendarClock}>{t("Conservation")}</CardTitle>
          <CardDescription>
            {t("Journaux propres à chaque nœud (non synchronisés).")}{" "}
            {cfg && (
              <span data-testid="retention-summary">
                {(cfg.retentionDays ?? 7) > 1
                  ? t("Gardés {n} jours, {m} Mo au plus.", { n: cfg.retentionDays ?? 7, m: fmtInt.format(cfg.maxSizeMb ?? 500) })
                  : t("Gardés {n} jour, {m} Mo au plus.", { n: cfg.retentionDays ?? 7, m: fmtInt.format(cfg.maxSizeMb ?? 500) })}
                {cfg.dnsQueries === false && ` ${t("Requêtes DNS non journalisées.")}`}
                {cfg.dhcpEvents === false && ` ${t("Événements DHCP non journalisés.")}`}
              </span>
            )}
          </CardDescription>
        </div>
        <div className="flex flex-wrap gap-2">
          {perms.allowed("config.write") && (
            <WriteGuard>
              <Button variant="outline" size="sm" onClick={() => setEditing(true)} disabled={!cfg}>
                <Settings2 /> {t("Réglages")}
              </Button>
            </WriteGuard>
          )}
          {perms.allowed("admin") && (
            <Button variant="outline" size="sm" className="text-destructive hover:text-destructive" onClick={() => setPurging(true)}>
              <Eraser /> {t("Vider les journaux")}
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent>
        {!s ? (
          status.isError ? (
            <p className="text-sm text-muted-foreground">{t("État indisponible.")}</p>
          ) : (
            <Skeleton className="h-12 w-full" />
          )
        ) : (
          <>
            {s.paused && (
              <p className="mb-4 flex items-start gap-2 text-sm text-warning" role="status" data-testid="logs-paused">
                <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
                {t("Journaux suspendus : il ne reste que {n} Mo sur le disque des données. Libérez de la place ; ils reprennent seuls.", {
                  n: fmtInt.format(Math.floor((s.freeBytes ?? 0) / 1048576)),
                })}
              </p>
            )}
            <dl className="grid grid-cols-2 gap-4 lg:grid-cols-4">
              {fig(
                t("Entrées"),
                fmtInt.format((s.dnsEntries ?? 0) + (s.dhcpEntries ?? 0)),
                `${fmtInt.format(s.dnsEntries ?? 0)} DNS · ${fmtInt.format(s.dhcpEntries ?? 0)} DHCP`,
              )}
              {fig(t("Taille"), formatMb(s.sizeBytes), cfg ? t("sur {n} Mo au plus", { n: fmtInt.format(cfg.maxSizeMb ?? 500) }) : undefined)}
              {fig(t("Plus ancienne"), <span className="text-base">{s.oldest ? formatDateTime(s.oldest) : "—"}</span>)}
              {fig(
                t("Perdues"),
                <span className="inline-flex items-center gap-1.5">
                  {dropped > 0 && <TriangleAlert className="size-4" aria-hidden />}
                  {fmtInt.format(dropped)}
                </span>,
                dropped > 0 ? t("non écrites depuis le démarrage") : t("aucune depuis le démarrage"),
                dropped > 0 ? "warning" : undefined,
              )}
            </dl>
            {(s.limited ?? 0) > 0 && (
              <p className="mt-4 text-sm text-muted-foreground" data-testid="logs-limited">
                {t("Un client pose trop de questions : {n} n'ont pas été journalisées depuis le démarrage. Dernier concerné : {client}, le {date}. Il reçoit toujours ses réponses.", {
                  n: fmtInt.format(s.limited ?? 0),
                  client: s.limitedClient ?? "",
                  date: formatDateTime(s.limitedAt),
                })}
              </p>
            )}
          </>
        )}
      </CardContent>
      {cfg && <SettingsDialog open={editing} onOpenChange={setEditing} initial={cfg} />}
      <ConfirmDialog
        open={purging}
        onOpenChange={setPurging}
        title={t("Vider les journaux de ce nœud ?")}
        description={t("Toutes les requêtes DNS et tous les événements DHCP enregistrés sur ce nœud sont effacés. Le journal d'audit est gardé. L'autre nœud garde ses propres journaux.")}
        confirmLabel={t("Vider les journaux")}
        destructive
        onConfirm={() => purge.mutateAsync()}
      />
    </Card>
  )
}

type Form = { dnsQueries: boolean; dhcpEvents: boolean; retentionDays: string; maxSizeMb: string }

function SettingsDialog({ open, onOpenChange, initial }: { open: boolean; onOpenChange: (o: boolean) => void; initial: LogSettings }) {
  const qc = useQueryClient()
  const toForm = (c: LogSettings): Form => ({
    dnsQueries: c.dnsQueries !== false,
    dhcpEvents: c.dhcpEvents !== false,
    retentionDays: String(c.retentionDays ?? 7),
    maxSizeMb: String(c.maxSizeMb ?? 500),
  })
  const [form, setForm] = React.useState<Form>(() => toForm(initial))
  const [local, setLocal] = React.useState<Record<string, string>>({})
  const save = useMutation({
    // The API replaces all the log settings: start from what is stored now (historyDays is set in Paramètres > Sauvegarde).
    mutationFn: async (patch: Partial<LogSettings>) => api.put("/logs/settings", { body: { ...(await api.get("/logs/settings")), ...patch } }),
    meta: { silent: true },
    onSuccess: (c) => {
      qc.setQueryData(qk.logSettings, c)
      toast.success(t("Réglages des journaux enregistrés."))
      onOpenChange(false)
    },
  })
  React.useEffect(() => {
    if (open) {
      setForm(toForm(initial))
      setLocal({})
      save.reset()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  const set = (patch: Partial<Form>) => {
    setForm((f) => ({ ...f, ...patch }))
    setLocal({})
  }
  const err = (k: string) => local[k] ?? fieldError(save.error, k)
  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const days = Number(form.retentionDays)
    const mb = Number(form.maxSizeMb)
    const errs: Record<string, string> = {}
    if (!/^\d+$/.test(form.retentionDays.trim()) || days < 1 || days > 365) errs.retentionDays = t("Entre 1 et 365 jours.")
    if (!/^\d+$/.test(form.maxSizeMb.trim()) || mb < 10 || mb > 100000) errs.maxSizeMb = t("Entre 10 et 100 000 Mo.")
    if (Object.keys(errs).length) return setLocal(errs)
    save.mutate({ dnsQueries: form.dnsQueries, dhcpEvents: form.dhcpEvents, retentionDays: days, maxSizeMb: mb })
  }

  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: form })
  return (
    <Dialog open={open} onOpenChange={(o) => !save.isPending && requestOpenChange(o)}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit} className="space-y-5" noValidate>
          <DialogHeader>
            <DialogTitle>{t("Réglages des journaux")}</DialogTitle>
            <DialogDescription>{t("Les mêmes réglages sur tous les nœuds ; chaque nœud garde ses propres journaux.")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="log-dns">{t("Journaliser les requêtes DNS")}</Label>
              <Switch id="log-dns" checked={form.dnsQueries} onCheckedChange={(v) => set({ dnsQueries: v })} />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="log-dhcp">{t("Journaliser les événements DHCP")}</Label>
              <Switch id="log-dhcp" checked={form.dhcpEvents} onCheckedChange={(v) => set({ dhcpEvents: v })} />
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label={t("Conserver (jours)")} htmlFor="log-days" help={t("De 1 à 365.")} error={err("retentionDays")}>
                <Input
                  id="log-days"
                  type="number"
                  inputMode="numeric"
                  min={1}
                  max={365}
                  value={form.retentionDays}
                  onChange={(e) => set({ retentionDays: e.target.value })}
                />
              </Field>
              <Field label={t("Taille max (Mo)")} htmlFor="log-mb" help={t("Les plus anciennes partent d'abord.")} error={err("maxSizeMb")}>
                <Input
                  id="log-mb"
                  type="number"
                  inputMode="numeric"
                  min={10}
                  max={100000}
                  value={form.maxSizeMb}
                  onChange={(e) => set({ maxSizeMb: e.target.value })}
                />
              </Field>
            </div>
          </div>
          <FormError message={formError(save.error, ["dnsQueries", "dhcpEvents", "retentionDays", "maxSizeMb"])} />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => requestOpenChange(false)} disabled={save.isPending}>
              {t("Annuler")}
            </Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {t("Enregistrer")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
