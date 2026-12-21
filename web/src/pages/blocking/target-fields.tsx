import type * as React from "react"
import { useQuery } from "@tanstack/react-query"
import { interfacesQuery, vlansQuery } from "@/api/queries"
import type { BlockTargetKind } from "@/api/types"
import { Field } from "@/components/form-field"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { defaultSchedule, scheduleLabel, weekDays, type PolicySchedule } from "@/lib/blocking"
import { t } from "@/lib/i18n"
import { isCidr } from "@/lib/net"

/*
 * Target (interface, VLAN, client network) and hours: the same fields for the
 * "where to block" policies and for the service rules.
 */

export type TargetForm<K extends string = BlockTargetKind> = { targetKind: K; iface: string; vlan: string; network: string }
export type ScheduleForm = { scheduled: boolean; schedule: PolicySchedule }

/** VLAN number → name. */
export function useVlanNames() {
  const vlans = useQuery(vlansQuery)
  const m = new Map<string, string>()
  for (const v of vlans.data?.items ?? []) if (v.vlanId != null && v.name) m.set(String(v.vlanId), v.name)
  return m
}

export function toTargetForm<K extends string>(kind: K, target: string): TargetForm<K> {
  return {
    targetKind: kind,
    iface: kind === "interface" ? target : "",
    vlan: kind === "vlan" ? target : "",
    network: kind === "network" ? target : "",
  }
}

export function toScheduleForm(s?: PolicySchedule | null): ScheduleForm {
  return { scheduled: !!s, schedule: s ? { ...s, days: [...s.days] } : defaultSchedule }
}

/** Target chosen in the form; an error goes into `errs.target`. */
export function readTarget(f: TargetForm<string>, errs: Record<string, string>): string {
  switch (f.targetKind) {
    case "interface":
      if (!f.iface) errs.target = t("Choisissez une interface.")
      return f.iface
    case "vlan": {
      const v = f.vlan.trim()
      const n = Number(v)
      if (!/^\d+$/.test(v) || n < 1 || n > 4094) errs.target = t("Numéro de VLAN entre 1 et 4094.")
      return v
    }
    case "network": {
      const n = f.network.trim()
      if (!isCidr(n)) errs.target = t("Réseau non valide (ex. : 192.168.20.0/24).")
      return n
    }
  }
  return ""
}

/** Hours chosen in the form (null = always); errors go into `errs["schedule.…"]`. */
export function readSchedule(f: ScheduleForm, errs: Record<string, string>): PolicySchedule | null {
  if (!f.scheduled) return null
  const s = f.schedule
  if (s.days.length === 0) errs["schedule.days"] = t("Choisissez au moins un jour.")
  if (!/^\d{2}:\d{2}$/.test(s.from)) errs["schedule.from"] = t("Heure de début requise.")
  if (!/^\d{2}:\d{2}$/.test(s.to)) errs["schedule.to"] = t("Heure de fin requise.")
  else if (s.to === s.from) errs["schedule.to"] = t("La fin doit différer du début.")
  return s
}

export function TargetFields<K extends string>({
  form,
  set,
  error,
  withAll,
}: {
  form: TargetForm<K>
  set: (patch: Partial<TargetForm<K>>) => void
  error?: string
  /** Offer "every client" too. */
  withAll?: boolean
}) {
  const ifaces = useQuery({ ...interfacesQuery, refetchInterval: false })
  const vlanNames = useVlanNames()
  const names = (ifaces.data?.items ?? []).filter((i) => i.type !== "loopback").map((i) => i.name ?? "").filter(Boolean)
  if (form.iface && !names.includes(form.iface)) names.push(form.iface)
  const vlanName = vlanNames.get(form.vlan.trim())
  return (
    <>
      <Field label={t("Type de cible")} htmlFor="pol-kind">
        <Select value={form.targetKind} onValueChange={(v) => set({ targetKind: v as K })}>
          <SelectTrigger id="pol-kind" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {withAll && <SelectItem value="all">{t("Tous les appareils")}</SelectItem>}
            <SelectItem value="interface">{t("Interface")}</SelectItem>
            <SelectItem value="vlan">VLAN</SelectItem>
            <SelectItem value="network">{t("Réseau client")}</SelectItem>
          </SelectContent>
        </Select>
      </Field>
      {form.targetKind === "interface" && (
        <Field label={t("Interface")} htmlFor="pol-iface" error={error}>
          <Select value={form.iface} onValueChange={(v) => set({ iface: v } as Partial<TargetForm<K>>)}>
            <SelectTrigger id="pol-iface" className="w-full font-mono">
              <SelectValue placeholder={ifaces.isPending ? t("Chargement…") : t("Choisir une interface")} />
            </SelectTrigger>
            <SelectContent>
              {names.map((n) => (
                <SelectItem key={n} value={n} className="font-mono">
                  {n}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
      )}
      {form.targetKind === "vlan" && (
        <Field
          label={t("Numéro de VLAN")}
          htmlFor="pol-vlan"
          help={vlanName ? t("VLAN « {name} »", { name: vlanName }) : t("Entre 1 et 4094.")}
          error={error}
        >
          <Input
            id="pol-vlan"
            inputMode="numeric"
            value={form.vlan}
            onChange={(e) => set({ vlan: e.target.value } as Partial<TargetForm<K>>)}
            placeholder="20"
          />
        </Field>
      )}
      {form.targetKind === "network" && (
        <Field label={t("Réseau des clients")} htmlFor="pol-net" help={t("Adresse et masque, ex. : 192.168.20.0/24.")} error={error}>
          <Input
            id="pol-net"
            autoCapitalize="none"
            spellCheck={false}
            className="font-mono"
            value={form.network}
            onChange={(e) => set({ network: e.target.value } as Partial<TargetForm<K>>)}
            placeholder="192.168.20.0/24"
          />
        </Field>
      )}
    </>
  )
}

export function ScheduleFields({
  form,
  set,
  err,
  after,
}: {
  form: ScheduleForm
  set: (patch: Partial<ScheduleForm>) => void
  err: (field: string) => string | undefined
  /** What happens outside these hours. */
  after: React.ReactNode
}) {
  const s = form.schedule
  const change = (patch: Partial<PolicySchedule>) => set({ schedule: { ...s, ...patch } })
  return (
    <div className="space-y-3 rounded-lg border p-3">
      <label className="flex items-center justify-between gap-3 text-sm font-medium">
        <span>
          {t("Seulement à certaines heures")}
          <span className="block text-xs font-normal text-muted-foreground">
            {t("Ex. : bloquer de 21 h à 7 h sur le VLAN des enfants. Heure du serveur.")}
          </span>
        </span>
        <Switch checked={form.scheduled} onCheckedChange={(v) => set({ scheduled: v })} aria-label={t("Seulement à certaines heures")} />
      </label>
      {form.scheduled && (
        <>
          <Field label={t("Jours")} error={err("schedule.days")}>
            <div className="flex flex-wrap gap-1" role="group" aria-label={t("Jours")}>
              {weekDays.map((d) => {
                const on = s.days.includes(d.n)
                return (
                  <Button
                    key={d.n}
                    type="button"
                    size="icon-sm"
                    variant={on ? "default" : "outline"}
                    aria-pressed={on}
                    aria-label={d.label}
                    title={d.label}
                    onClick={() => change({ days: on ? s.days.filter((x) => x !== d.n) : [...s.days, d.n].sort((a, b) => a - b) })}
                  >
                    {d.short}
                  </Button>
                )
              })}
            </div>
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label={t("De")} htmlFor="pol-from" error={err("schedule.from")}>
              <Input id="pol-from" type="time" value={s.from} onChange={(e) => change({ from: e.target.value })} />
            </Field>
            <Field label={t("À")} htmlFor="pol-to" error={err("schedule.to")}>
              <Input id="pol-to" type="time" value={s.to} onChange={(e) => change({ to: e.target.value })} />
            </Field>
          </div>
          <p className="text-xs text-muted-foreground">
            {scheduleLabel(s)}. {after}
          </p>
        </>
      )}
    </div>
  )
}
