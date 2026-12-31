import type { DhcpLogEvent, DnsLogSource } from "@/api/types"
import { LOCALE, PCT } from "./format"
import { t, tr } from "./i18n"

/* Labels and helpers for the DNS / DHCP logs and the dashboard. */

export const fmtInt = new Intl.NumberFormat(LOCALE)
export const fmtOneDecimal = new Intl.NumberFormat(LOCALE, { minimumFractionDigits: 1, maximumFractionDigits: 1 })

/** Queries per second: a small but non-zero rate is "< 0,1", never "0,0". */
export function formatRate(v: number): string {
  return v > 0 && v < 0.05 ? `< ${fmtOneDecimal.format(0.1)}` : fmtOneDecimal.format(v)
}

export const dnsSources: DnsLogSource[] = ["local", "cache", "stale", "forwarder", "blocked", "safesearch", "refused", "error"]
export const dnsSourceLabel: Record<DnsLogSource, string> = {
  local: "local",
  cache: "cache",
  stale: t("cache périmé"),
  forwarder: t("redirecteur"),
  blocked: t("bloqué"),
  safesearch: t("recherche sécurisée"),
  refused: tr("refusé", "refused"),
  error: t("erreur"),
}
export const dnsSourceClass: Record<DnsLogSource, string> = {
  local: "border-brand/40 text-brand",
  cache: "border-success/40 text-success",
  stale: "border-warning/50 text-warning",
  forwarder: "text-muted-foreground",
  blocked: "border-warning/50 text-warning",
  safesearch: "border-brand/40 text-brand",
  refused: "border-warning/50 text-warning",
  error: "border-destructive/40 text-destructive",
}

export const rcodes = ["NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED"] as const
export function rcodeClass(rcode?: string): string {
  switch (rcode) {
    case "NOERROR":
      return "border-success/40 bg-success/10 text-success"
    case "NXDOMAIN":
      return "border-border bg-muted text-muted-foreground"
    case "SERVFAIL":
      return "border-destructive/40 bg-destructive/10 text-destructive"
    case "REFUSED":
      return "border-warning/50 bg-warning/10 text-warning"
  }
  return "text-muted-foreground"
}

export const queryTypes = ["A", "AAAA", "CNAME", "MX", "TXT", "PTR", "SRV", "NS", "SOA", "HTTPS", "SVCB", "CAA", "TLSA", "SSHFP", "NAPTR", "URI", "DNAME", "ANY"] as const

export const dhcpEvents: DhcpLogEvent[] = ["offer", "ack", "nak", "release", "decline", "expire", "ignored"]
export const dhcpEventLabel: Record<DhcpLogEvent, string> = {
  offer: t("offre"),
  ack: t("attribution (ack)"),
  nak: t("refus (nak)"),
  release: t("libération"),
  decline: t("refusée par le client (decline)"),
  expire: t("expirée"),
  ignored: tr("ignorée", "ignored"),
}
/** Short label for the table badge. */
export const dhcpEventShort: Record<DhcpLogEvent, string> = {
  offer: t("offre"),
  ack: t("attribution"),
  nak: t("refus"),
  release: t("libération"),
  decline: t("refusée (client)"),
  expire: t("expirée"),
  ignored: tr("ignorée", "ignored"),
}
export const dhcpEventClass: Record<DhcpLogEvent, string> = {
  offer: "border-brand/40 text-brand",
  ack: "border-success/40 text-success",
  nak: "border-destructive/40 text-destructive",
  release: "text-muted-foreground",
  decline: "border-warning/50 text-warning",
  expire: "text-muted-foreground",
  ignored: "border-border bg-muted text-muted-foreground",
}

export type Period = "15m" | "1h" | "24h" | "7d" | "custom"
export const periods: { value: Period; label: string; seconds?: number }[] = [
  { value: "15m", label: t("15 dernières min"), seconds: 15 * 60 },
  { value: "1h", label: t("Dernière heure"), seconds: 3600 },
  { value: "24h", label: t("Dernières 24 h"), seconds: 86400 },
  { value: "7d", label: t("7 derniers jours"), seconds: 7 * 86400 },
  { value: "custom", label: t("Personnalisée…") },
]
export const isPeriod = (v: string | null): v is Period => periods.some((p) => p.value === v)

/** Value of a datetime-local input ("2026-11-26T10:05") as an ISO date, or undefined. */
export function localToIso(v?: string | null): string | undefined {
  if (!v) return undefined
  const d = new Date(v)
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString()
}

/** Start of the day of a date input ("2026-11-26"), in local time, or undefined: the field also accepts a year like 20261. */
export function dayToIso(v: string, addDays = 0): string | undefined {
  const d = new Date(`${v}T00:00:00`)
  if (!v || Number.isNaN(d.getTime())) return undefined
  d.setDate(d.getDate() + addDays)
  return d.toISOString()
}

/** Last day a date input may offer: without it, browsers accept years of 6 digits. */
export const LAST_DAY = "9999-12-31"

/** ISO date -> value for a datetime-local input (local time). */
export function isoToLocal(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0")
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`
}

/** from/to sent to the server for a period (relative ones are computed now). */
export function periodRange(period: Period, from?: string | null, to?: string | null): { from?: string; to?: string } {
  if (period === "custom") return { from: localToIso(from), to: localToIso(to) }
  const s = periods.find((p) => p.value === period)?.seconds ?? 3600
  return { from: new Date(Date.now() - s * 1000).toISOString() }
}

const hms = new Intl.DateTimeFormat(LOCALE, { hour: "2-digit", minute: "2-digit", second: "2-digit" })
const full = new Intl.DateTimeFormat(LOCALE, { dateStyle: "full", timeStyle: "medium" })
const dayShort = new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "short" })
export const hhmm = new Intl.DateTimeFormat(LOCALE, { hour: "2-digit", minute: "2-digit" })

/** "14:05:09" for today, "26 nov. 14:05:09" otherwise; full date for the title. */
export function logTime(value?: string): { short: string; title: string } {
  if (!value) return { short: "—", title: "" }
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return { short: "—", title: "" }
  const today = d.toDateString() === new Date().toDateString()
  return { short: today ? hms.format(d) : `${dayShort.format(d)} ${hms.format(d)}`, title: full.format(d) }
}

/** Bytes as "12,3 Mo" (1 Mo = 1 048 576 octets, like the size limit applied by the server). */
export function formatMb(bytes?: number): string {
  const mb = (bytes ?? 0) / 1_048_576
  return `${mb.toLocaleString(LOCALE, { maximumFractionDigits: mb < 10 ? 1 : 0 })} ${tr("Mo", "MB")}`
}

/** Short size: "812 o", "4,2 Ko", "1,3 Mo". */
export function formatSize(bytes?: number): string {
  const b = bytes ?? 0
  if (b < 1024) return `${b} ${tr("o", "B")}`
  if (b < 1_048_576) return `${(b / 1024).toLocaleString(LOCALE, { maximumFractionDigits: 1 })} ${tr("Ko", "KB")}`
  return formatMb(b)
}

/** Percent 0..100 as "72 %" ("4,5 %" under 10). */
export function formatPct(p?: number | null): string {
  if (p === undefined || p === null || !Number.isFinite(p)) return "—"
  return `${p.toLocaleString(LOCALE, { maximumFractionDigits: p > 0 && p < 10 ? 1 : 0 })}${PCT}`
}

/** Compact count for axis ticks: 950, 1,2 k, 12 k, 1,5 M. */
export function compact(n: number): string {
  return new Intl.NumberFormat(LOCALE, { notation: "compact", maximumFractionDigits: 1 }).format(n)
}

/** The leases of a scope: IPv4 and IPv6 ones are on two tabs. */
export const leasesLink = (scopeId: string, v6: boolean) => `/dhcp/leases?${v6 ? "v=6&" : ""}scope=${encodeURIComponent(scopeId)}`

type NamedScope = { id?: string; name?: string }

/** Scopes to choose from in the DHCP log, which holds both versions: two of them may have the same name. */
export const scopeOptions = (v4: NamedScope[] = [], v6: NamedScope[] = []) => [
  ...v4.map((s) => ({ value: s.id ?? "", label: s.name || s.id || "" })),
  ...v6.map((s) => ({ value: s.id ?? "", label: `${s.name || s.id || ""} (IPv6)` })),
]
