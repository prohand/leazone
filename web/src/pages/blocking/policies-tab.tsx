import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Clock, Info, Loader2, Pencil, Plus, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { blockingSettingsQuery, blockPoliciesQuery, qk } from "@/api/queries"
import type { BlockPolicy, BlockPolicyInput, BlockTargetKind } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { Field, FormError, LoadError } from "@/components/form-field"
import { WriteGuard } from "@/components/read-only"
import { BlockSpinner } from "@/components/spinner"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { useUndoToast } from "@/components/undo-toast"
import { usePermissions } from "@/hooks/use-cluster"
import { scheduleLabel, targetKindLabel } from "@/lib/blocking"
import { fieldError, formError } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { cn } from "@/lib/utils"
import { LOCALE } from "@/lib/format"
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

// Most precise first, as the server applies them.
const kindOrder: Record<BlockTargetKind, number> = { network: 0, vlan: 1, interface: 2 }

function EffectBadge({ enabled }: { enabled: boolean }) {
  return enabled ? (
    <Badge variant="outline" className="border-destructive/40 text-destructive">
      {t("Bloquer")}
    </Badge>
  ) : (
    <Badge variant="outline" className="border-success/40 text-success">
      {t("Ne pas bloquer")}
    </Badge>
  )
}

/** Where blocking applies: per interface, VLAN or client network. */
export function PoliciesTab() {
  const qc = useQueryClient()
  const perms = usePermissions()
  const canEdit = perms.can("config.write")
  const policies = useQuery(blockPoliciesQuery)
  const settings = useQuery(blockingSettingsQuery)
  const vlanNames = useVlanNames()
  const [editing, setEditing] = React.useState<{ policy: BlockPolicy | null } | null>(null)
  const [deleting, setDeleting] = React.useState<BlockPolicy | null>(null)

  const undoToast = useUndoToast()
  const remove = useMutation({
    mutationFn: (id: string) => api.deleteTracked("/blocking/policies/{id}", { params: { id } }),
    onSuccess: (entry) => {
      undoToast(t("Règle supprimée."), entry)
      void qc.invalidateQueries({ queryKey: qk.blockPolicies })
    },
  })

  const items = [...(policies.data?.items ?? [])].sort(
    (a, b) => kindOrder[a.targetKind] - kindOrder[b.targetKind] || a.target.localeCompare(b.target, LOCALE, { numeric: true }),
  )
  const label = (p: BlockPolicy) =>
    p.targetKind === "vlan" ? `VLAN ${p.target}${vlanNames.get(p.target) ? ` · ${vlanNames.get(p.target)}` : ""}` : p.target

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <p className="flex max-w-2xl items-start gap-2 text-sm text-muted-foreground">
          <Info className="mt-0.5 size-4 shrink-0" />
          {t("La règle la plus précise gagne : réseau client, puis VLAN, puis interface. Sinon : réglage par défaut. Une règle limitée à certaines heures ne compte qu'à ces heures (heure du serveur).")}{" "}
          {t("Une cible « Ne pas bloquer » échappe aussi aux services bloqués pour une cible plus large.")}
        </p>
        {perms.allowed("config.write") && (
          <WriteGuard>
            <Button onClick={() => setEditing({ policy: null })} data-shortcut="new" aria-keyshortcuts="n">
              <Plus /> {t("Ajouter une règle")}
            </Button>
          </WriteGuard>
        )}
      </div>
      {policies.isPending ? (
        <BlockSpinner />
      ) : policies.isLoadingError ? (
        <LoadError error={policies.error} onRetry={() => void policies.refetch()} retrying={policies.isFetching} />
      ) : (
        <div className="rounded-lg border">
          <Table stacked>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="text-xs text-muted-foreground">{t("Cible")}</TableHead>
                <TableHead className="text-xs text-muted-foreground">{t("Blocage")}</TableHead>
                <TableHead className="text-xs text-muted-foreground">{t("Horaires")}</TableHead>
                <TableHead className="text-xs text-muted-foreground">{t("Commentaire")}</TableHead>
                <TableHead className="w-0" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((p) => (
                <TableRow key={p.id ?? `${p.targetKind}-${p.target}`}>
                  <TableCell>
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="secondary">{targetKindLabel[p.targetKind]}</Badge>
                      <span className="font-mono text-sm">{label(p)}</span>
                    </div>
                  </TableCell>
                  <TableCell label={t("Blocage")}>
                    <EffectBadge enabled={p.enabled} />
                  </TableCell>
                  <TableCell label={t("Horaires")} className="text-sm">
                    {p.schedule ? (
                      <span className="inline-flex items-center gap-1.5" data-testid="policy-schedule">
                        <Clock className="size-3.5 text-muted-foreground" />
                        {scheduleLabel(p.schedule)}
                      </span>
                    ) : (
                      <span className="text-muted-foreground">{t("Toujours")}</span>
                    )}
                  </TableCell>
                  <TableCell label={t("Commentaire")} data-empty={p.comment ? undefined : ""} className="text-sm text-muted-foreground">{p.comment || "—"}</TableCell>
                  <TableCell>
                    {canEdit && (
                      <div className="flex justify-end gap-1">
                        <Button variant="ghost" size="icon-sm" aria-label={t("Modifier {name}", { name: label(p) })} onClick={() => setEditing({ policy: p })}>
                          <Pencil />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          className="text-muted-foreground hover:text-destructive"
                          aria-label={t("Supprimer {name}", { name: label(p) })}
                          onClick={() => setDeleting(p)}
                        >
                          <Trash2 />
                        </Button>
                      </div>
                    )}
                  </TableCell>
                </TableRow>
              ))}
              <TableRow className="bg-muted/30 hover:bg-muted/30" data-testid="policy-default">
                <TableCell>
                  <span className="text-sm font-medium">{t("Partout ailleurs")}</span>
                </TableCell>
                <TableCell label={t("Blocage")}>{settings.data ? <EffectBadge enabled={settings.data.defaultEnabled !== false} /> : "—"}</TableCell>
                <TableCell data-empty="" />
                <TableCell label={t("Commentaire")} className="text-sm text-muted-foreground">{t("Réglage par défaut (onglet Réglages)")}</TableCell>
                <TableCell data-empty="" />
              </TableRow>
            </TableBody>
          </Table>
        </div>
      )}
      <PolicyDialog
        open={!!editing}
        onOpenChange={(o) => !o && setEditing(null)}
        policy={editing?.policy ?? null}
        defaultEnabled={settings.data?.defaultEnabled !== false}
      />
      {deleting && (
        <ConfirmDialog
          open={!!deleting}
          onOpenChange={(o) => !o && setDeleting(null)}
          title={t("Supprimer la règle pour {name} ?", { name: label(deleting) })}
          description={t("Cette cible suivra ensuite une règle moins précise, ou le réglage par défaut.")}
          confirmLabel={t("Supprimer")}
          destructive
          onConfirm={() => remove.mutateAsync(deleting.id ?? "")}
        />
      )}
    </div>
  )
}

type Form = TargetForm & ScheduleForm & { enabled: "on" | "off"; comment: string }

function PolicyDialog({
  open,
  onOpenChange,
  policy,
  defaultEnabled,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  policy: BlockPolicy | null
  /** Default setting: a new rule usually says the opposite. */
  defaultEnabled: boolean
}) {
  const qc = useQueryClient()
  const [form, setForm] = React.useState<Form>({
    ...toTargetForm<BlockTargetKind>("interface", ""),
    ...toScheduleForm(),
    enabled: "off",
    comment: "",
  })
  const [local, setLocal] = React.useState<Record<string, string>>({})

  const save = useMutation({
    mutationFn: (body: BlockPolicyInput) =>
      policy?.id ? api.put("/blocking/policies/{id}", { params: { id: policy.id }, body }) : api.post("/blocking/policies", { body }),
    meta: { silent: true },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.blockPolicies })
      toast.success(policy ? t("Règle modifiée.") : t("Règle ajoutée."))
      onOpenChange(false)
    },
  })

  React.useEffect(() => {
    if (open) {
      const p = policy
      setForm({
        ...toTargetForm(p?.targetKind ?? "interface", p?.target ?? ""),
        ...toScheduleForm(p?.schedule),
        enabled: p ? (p.enabled ? "on" : "off") : defaultEnabled ? "off" : "on",
        comment: p?.comment ?? "",
      })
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
    setLocal(errs)
    if (Object.keys(errs).length) return
    save.mutate({
      targetKind: form.targetKind,
      target,
      enabled: form.enabled === "on",
      comment: form.comment.trim() || undefined,
      schedule,
    })
  }

  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: form })
  return (
    <Dialog open={open} onOpenChange={requestOpenChange}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-lg">
        <form onSubmit={submit} className="space-y-4">
          <DialogHeader>
            <DialogTitle>{policy ? t("Modifier la règle") : t("Où bloquer ?")}</DialogTitle>
            <DialogDescription>{t("Choisissez une cible puis si le blocage s'y applique.")}</DialogDescription>
          </DialogHeader>
          <TargetFields form={form} set={set} error={err("target")} />
          <Field label={t("Blocage")} error={err("enabled")}>
            <RadioGroup value={form.enabled} onValueChange={(v) => set({ enabled: v as Form["enabled"] })} className="grid-cols-2">
              {(["on", "off"] as const).map((v) => (
                <Label
                  key={v}
                  htmlFor={`pol-${v}`}
                  className={cn(
                    "flex cursor-pointer items-center gap-2 rounded-lg border p-3 font-normal",
                    form.enabled === v && "border-primary",
                  )}
                >
                  <RadioGroupItem value={v} id={`pol-${v}`} />
                  {v === "on" ? t("Bloquer") : t("Ne pas bloquer")}
                </Label>
              ))}
            </RadioGroup>
          </Field>
          <ScheduleFields
            form={form}
            set={set}
            err={err}
            after={t("Hors de ces heures, la règle suivante (moins précise) ou le réglage par défaut s'applique.")}
          />
          <Field label={t("Commentaire (facultatif)")} htmlFor="pol-comment" error={err("comment")}>
            <Input id="pol-comment" value={form.comment} onChange={(e) => set({ comment: e.target.value })} placeholder={t("Ex. : pas de blocage pour le bureau")} />
          </Field>
          <FormError message={formError(save.error, ["targetKind", "target", "enabled", "comment", "schedule.days", "schedule.from", "schedule.to"])} />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => requestOpenChange(false)}>
              {t("Annuler")}
            </Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {policy ? t("Enregistrer") : t("Ajouter")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
