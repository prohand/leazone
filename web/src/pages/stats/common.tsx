import type * as React from "react"
import { Link } from "react-router"
import { type LucideIcon } from "lucide-react"
import type { TopCount } from "@/api/types"

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { fmtInt } from "@/lib/logs"
import { cn } from "@/lib/utils"
import { LOCALE, PCT } from "@/lib/format"
import { t, tr } from "@/lib/i18n"

/* Building blocks shared by the DNS and DHCP tabs of the statistics page. */

export const fmtCompact = new Intl.NumberFormat(LOCALE, { notation: "compact", maximumSignificantDigits: 3 })
const fmtPct = new Intl.NumberFormat(LOCALE, { maximumFractionDigits: 1 })
const whenFmt = new Intl.DateTimeFormat(LOCALE, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })
const dayFmt = new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "long" })

/** a / b as "4,2 %" ("—" when b is 0). */
export function share(a?: number, b?: number): string {
  if (!b) return "—"
  return `${fmtPct.format(((a ?? 0) / b) * 100)}${PCT}`
}

export function ratio(a?: number, b?: number): number {
  return b ? ((a ?? 0) / b) * 100 : 0
}

/** Milliseconds: "0,25 ms", "4,5 ms", "38 ms", "1,2 s". */
export function ms(v?: number): string {
  if (v === undefined || v === null || !Number.isFinite(v) || v <= 0) return "—"
  if (v >= 1000) return `${(v / 1000).toLocaleString(LOCALE, { maximumFractionDigits: 1 })} s`
  return `${v.toLocaleString(LOCALE, { maximumFractionDigits: v < 1 ? 2 : v < 10 ? 1 : 0 })} ms`
}

export const when = (t?: string | null) => (t ? whenFmt.format(new Date(t)) : "")
export const day = (t?: string | null) => (t ? dayFmt.format(new Date(t)) : "")

export type Delta = {
  /** Change: percent of the previous value ("pct") or difference of two percentages ("pts"). */
  value: number
  unit: "pct" | "pts"
  /** Which way is good news (colours the arrow); none: neutral. */
  good?: "up" | "down"
}

/** Change in percent of the previous value; null when there is nothing to compare with. */
export function deltaPct(cur?: number, prev?: number, good?: Delta["good"]): Delta | null {
  if (cur === undefined || prev === undefined || !prev) return null
  return { value: ((cur - prev) / prev) * 100, unit: "pct", good }
}

/** Change of a share (a / b), in points; null without previous data. */
export function deltaPts(a?: number, b?: number, pa?: number, pb?: number, good?: Delta["good"]): Delta | null {
  if (!b || !pb) return null
  return { value: (((a ?? 0) / b) * 100 - ((pa ?? 0) / pb) * 100), unit: "pts", good }
}

const fmtDelta = new Intl.NumberFormat(LOCALE, { maximumFractionDigits: 1, signDisplay: "exceptZero" })

/** "▲ 12 %" / "▼ 0,8 pt", green or red when one way is good news. */
export function DeltaBadge({ d, period }: { d: Delta; period?: string }) {
  const v = Math.abs(d.value) < 0.05 ? 0 : d.value
  const up = v > 0
  const tone = !v || !d.good ? "text-muted-foreground" : (up ? d.good === "up" : d.good === "down") ? "text-success" : "text-destructive"
  const text = d.unit === "pct" ? `${fmtDelta.format(v)}${PCT}` : `${fmtDelta.format(v)} pt${tr(Math.abs(v) >= 2, Math.round(Math.abs(v) * 10) !== 10) ? "s" : ""}`
  return (
    <span className={cn("inline-flex items-center gap-0.5 text-xs font-medium tabular-nums", tone)} title={t("Par rapport {p}", { p: period ?? t("à la période précédente") })}>
      <span aria-hidden>{!v ? "=" : up ? "▲" : "▼"}</span>
      <span className="sr-only">{!v ? t("stable") : up ? t("en hausse") : t("en baisse")}</span>
      {text}
    </span>
  )
}

export function Kpi({
  title,
  value,
  hint,
  tone,
  loading,
  delta,
  icon: Icon,
}: {
  title: string
  icon?: LucideIcon
  value: string
  hint?: React.ReactNode
  tone?: "warning" | "alert"
  loading?: boolean
  delta?: Delta | null
}) {
  return (
    <div className="min-w-0 p-4 sm:px-5" data-testid={`stat-${title}`}>
      <p className="flex items-center gap-1.5 text-sm text-muted-foreground">
        {Icon && <Icon className="size-4 shrink-0 text-brand" aria-hidden />}
        {title}
      </p>
      {loading ? (
        <Skeleton className="my-1 h-8 w-20" />
      ) : (
        <p className="mt-1 flex flex-wrap items-baseline gap-x-2">
          <span className={cn("text-2xl font-bold tracking-tight tabular-nums", tone === "warning" && "text-warning", tone === "alert" && "text-destructive")}>
            {value}
          </span>
          {delta && <DeltaBadge d={delta} />}
        </p>
      )}
      <p className="mt-0.5 min-h-4 text-xs text-muted-foreground">{loading ? "" : hint}</p>
    </div>
  )
}

/** Ranked list with an inline bar, the share of the total and a link to the logs. */
export function TopList({
  title,
  description,
  items,
  total,
  sub,
  linkOf,
  barClass = "bg-series-1",
  empty = t("Rien sur cette période."),
  testId,
  icon,
  iconOf,
}: {
  /** Icon before the name (logo of the site, kind of device). */
  iconOf?: (t: TopCount) => React.ReactNode
  icon?: LucideIcon
  title: string
  description?: string
  items?: TopCount[]
  total: number
  /** Second line under the name (e.g. the DHCP host name). */
  sub?: (t: TopCount) => string | undefined
  linkOf: (t: TopCount) => string
  barClass?: string
  empty?: string
  testId: string
}) {
  const list = (items ?? []).slice(0, 10)
  const max = Math.max(1, ...list.map((t) => t.count ?? 0))
  return (
    <Card className="min-w-0 gap-3" data-testid={testId}>
      <CardHeader>
        <CardTitle icon={icon} className="text-base">
          {title}
        </CardTitle>
        {description && <CardDescription>{description}</CardDescription>}
      </CardHeader>
      <CardContent>
        {list.length === 0 ? (
          <p className="text-sm text-muted-foreground">{empty}</p>
        ) : (
          <ol className="-mx-2 space-y-0.5">
            {list.map((t, i) => {
              const s = sub?.(t)
              return (
                <li key={t.name ?? i}>
                  <Link
                    to={linkOf(t)}
                    className="group flex items-center gap-2 rounded-md px-2 py-1 text-sm transition-colors hover:bg-muted/60 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
                  >
                    <span className="w-4 shrink-0 text-right text-xs text-muted-foreground tabular-nums">{i + 1}</span>
                    <span className="min-w-0 flex-1">
                      <span className="flex min-w-0 items-baseline gap-2">
                        {iconOf?.(t)}
                        <span className={cn("truncate font-mono text-xs", s && "max-w-[70%] shrink-0")} title={t.name}>
                          {t.name}
                        </span>
                        {s && <span className="truncate text-xs text-muted-foreground">{s}</span>}
                      </span>
                      <span className="mt-0.5 block h-1 w-full rounded-full bg-muted" aria-hidden>
                        <span className={cn("block h-1 rounded-full", barClass)} style={{ width: `${((t.count ?? 0) / max) * 100}%` }} />
                      </span>
                    </span>
                    <span className="w-16 shrink-0 text-right text-xs tabular-nums">{fmtInt.format(t.count ?? 0)}</span>
                    <span className="w-12 shrink-0 text-right text-xs text-muted-foreground tabular-nums">{share(t.count, total)}</span>
                  </Link>
                </li>
              )
            })}
          </ol>
        )}
      </CardContent>
    </Card>
  )
}

/** Horizontal bars with percentages (query types...); each line may link to the logs. */
export function ShareBars({ items, total, max = 8, linkOf }: { items?: TopCount[]; total: number; max?: number; linkOf?: (t: TopCount) => string }) {
  const list = (items ?? []).slice(0, max)
  const top = Math.max(1, ...list.map((t) => t.count ?? 0))
  if (list.length === 0) return <p className="text-sm text-muted-foreground">{t("Rien sur cette période.")}</p>
  return (
    <ul className="-mx-2 space-y-0.5">
      {list.map((x) => {
        const line = (
          <>
            <span className="w-16 shrink-0 font-mono text-xs">{x.name}</span>
            <span className="h-2 flex-1 overflow-hidden rounded-full bg-muted" aria-hidden>
              <span className="block h-2 rounded-full bg-series-1" style={{ width: `${((x.count ?? 0) / top) * 100}%` }} />
            </span>
            <span className="w-16 shrink-0 text-right text-xs text-muted-foreground tabular-nums">{fmtCompact.format(x.count ?? 0)}</span>
            <span className="w-12 shrink-0 text-right text-xs tabular-nums">{share(x.count, total)}</span>
          </>
        )
        const cls = "flex items-center gap-3 rounded-md px-2 py-1 text-sm"
        return (
          <li key={x.name}>
            {linkOf ? (
              <Link
                to={linkOf(x)}
                className={cn(cls, "transition-colors hover:bg-muted/60 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none")}
                aria-label={t("Voir les requêtes {n} dans les journaux", { n: x.name ?? "" })}
              >
                {line}
              </Link>
            ) : (
              <div className={cls}>{line}</div>
            )}
          </li>
        )
      })}
    </ul>
  )
}
