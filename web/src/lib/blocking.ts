import { useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { BlockingStatus, BlockListFormat, BlockRuleKind, BlockTargetKind } from "@/api/types"
import { urlHost } from "./net"
import { LOCALE, PCT } from "./format"
import { t, tr } from "./i18n"

export const fmtInt = new Intl.NumberFormat(LOCALE)
const hhmm = new Intl.DateTimeFormat(LOCALE, { hour: "2-digit", minute: "2-digit" })
const dayHhmm = new Intl.DateTimeFormat(LOCALE, { weekday: "long", hour: "2-digit", minute: "2-digit" })

/** "14:35", or "demain 14:35"-like ("jeudi 14:35") when not today. */
export function formatUntil(value?: string | null): string {
  if (!value) return ""
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return ""
  return d.toDateString() === new Date().toDateString() ? hhmm.format(d) : dayHhmm.format(d)
}

/** Blocked share: the server's percent, else computed. */
export function blockedPercent(s?: BlockingStatus): string {
  if (!s) return "—"
  const p = typeof s.percent === "number" ? s.percent : s.queries ? ((s.blocked ?? 0) / s.queries) * 100 : 0
  return `${p.toLocaleString(LOCALE, { maximumFractionDigits: p < 10 ? 1 : 0 })}${PCT}`
}

export const formatLabel: Record<BlockListFormat, string> = {
  auto: t("Automatique"),
  hosts: "hosts",
  domains: t("domaines"),
  adblock: "AdBlock",
}

export const targetKindLabel: Record<BlockTargetKind, string> = {
  interface: t("Interface"),
  vlan: "VLAN",
  network: t("Réseau client"),
}

export const pauseChoices = [
  { minutes: 5, label: "Pause 5 min" },
  { minutes: 60, label: "Pause 1 h" },
  { minutes: 1440, label: "Pause 24 h" },
] as const

/** Suggested public lists (one click in the "add a list" dialog). */
export const suggestedLists: { name: string; label: string; url: string; format: BlockListFormat }[] = [
  { name: "StevenBlack", label: "StevenBlack (hosts)", url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", format: "hosts" },
  { name: "OISD small", label: "OISD small (AdBlock)", url: "https://small.oisd.nl/", format: "adblock" },
  { name: "HaGeZi Light", label: t("HaGeZi Light (domaines)"), url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/light.txt", format: "domains" },
]

const DOMAIN = /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$/

/**
 * Domain typed by the user, cleaned up: lower case, no trailing dot, no
 * leading "*." (sub-domains are always included), host of a pasted URL.
 * Returns null when it is not a domain, or (with `multiLabel`) when it has a
 * single label ("com", "lan"): blocking it would block a whole TLD.
 */
export function cleanDomain(input: string, { multiLabel = false }: { multiLabel?: boolean } = {}): string | null {
  let v = input.trim().toLowerCase()
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(v)) v = urlHost(v) ?? ""
  v = v.replace(/^\*\./, "").replace(/\.$/, "")
  if (multiLabel && !v.includes(".")) return null
  return DOMAIN.test(v) ? v : null
}

/** Regular expression typed between slashes ("/^ads[0-9]+\\./"): the server checks it. */
export function cleanRule(input: string): string | null {
  const v = input.trim()
  return v.startsWith("/") ? v : cleanDomain(v)
}

/** Pause (minutes > 0) or resume (0) blocking, with a toast. */
export function usePauseBlocking() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (minutes: number) => api.post("/blocking/pause", { body: { minutes } }),
    onSuccess: (s, minutes) => {
      if (s) qc.setQueryData(qk.blockingStatus, s)
      void qc.invalidateQueries({ queryKey: qk.blockingStatus })
      if (minutes === 0) toast.success(t("Blocage repris."))
      else {
        const until = formatUntil(s?.pausedUntil ?? new Date(Date.now() + minutes * 60_000).toISOString())
        toast.success(t("Blocage en pause jusqu'à {d}.", { d: until }))
      }
    },
  })
}

/**
 * Add a domain to the blacklist (deny) or whitelist (allow). `silent`: the
 * caller shows the errors itself (form), so no global error toast.
 */
export function useAddRule({ silent = false }: { silent?: boolean } = {}) {
  const qc = useQueryClient()
  return useMutation({
    meta: { silent },
    mutationFn: (body: { domain: string; kind: BlockRuleKind; comment?: string }) => api.post("/blocking/rules", { body }),
    onSuccess: (_r, v) => {
      void qc.invalidateQueries({ queryKey: qk.blockRules })
      void qc.invalidateQueries({ queryKey: qk.blockingStatus })
      toast.success(v.kind === "allow" ? t("{name} ajouté à la liste blanche.", { name: v.domain }) : t("{name} ajouté à la liste noire.", { name: v.domain }))
    },
  })
}

export type PolicySchedule = { days: number[]; from: string; to: string }

export const defaultSchedule: PolicySchedule = { days: [1, 2, 3, 4, 5, 6, 7], from: "21:00", to: "07:00" }

/** Day names, 1 = Monday … 7 = Sunday. */
export const weekDays = [
  { n: 1, short: tr("L", "M"), label: t("lundi") },
  { n: 2, short: tr("M", "T"), label: t("mardi") },
  { n: 3, short: tr("M", "W"), label: t("mercredi") },
  { n: 4, short: tr("J", "T"), label: t("jeudi") },
  { n: 5, short: tr("V", "F"), label: t("vendredi") },
  { n: 6, short: tr("S", "S"), label: t("samedi") },
  { n: 7, short: tr("D", "S"), label: t("dimanche") },
] as const

const shortDay = tr(["", "lun", "mar", "mer", "jeu", "ven", "sam", "dim"], ["", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"])

/** "Tous les jours", "Lun → ven", "Sam, dim", "Lun, mer, ven". */
export function daysLabel(days: number[]): string {
  const d = [...new Set(days)].filter((x) => x >= 1 && x <= 7).sort((a, b) => a - b)
  if (d.length === 7) return t("Tous les jours")
  if (d.length >= 3 && d.every((x, i) => i === 0 || x === d[i - 1] + 1)) return `${cap(shortDay[d[0]])} → ${shortDay[d[d.length - 1]]}`
  return cap(d.map((x) => shortDay[x]).join(", "))
}
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)

/** "Tous les jours · 21:00 → 07:00 (lendemain)", or "Toujours". */
export function scheduleLabel(s?: PolicySchedule | null): string {
  if (!s) return t("Toujours")
  return `${daysLabel(s.days)} · ${s.from} → ${s.to}${s.to < s.from ? t(" (lendemain)") : ""}`
}
