import type * as React from "react"
import { Link } from "react-router"
import type { TopCount } from "@/api/types"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { downloadBlob } from "@/lib/download"
import { fmtInt } from "@/lib/logs"
import { cn } from "@/lib/utils"
import { LOCALE } from "@/lib/format"

/* Building blocks shared by the DNS and DHCP tabs of the statistics page. */

export const fmtCompact = new Intl.NumberFormat(LOCALE, { notation: "compact", maximumSignificantDigits: 3 })
const fmtPct = new Intl.NumberFormat(LOCALE, { maximumFractionDigits: 1 })
const whenFmt = new Intl.DateTimeFormat(LOCALE, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })
const dayFmt = new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "long" })

/** a / b as "4,2 %" ("—" when b is 0). */
export function share(a?: number, b?: number): string {
  if (!b) return "—"
  return `${fmtPct.format(((a ?? 0) / b) * 100)} %`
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

export function Kpi({
  title,
  value,
  hint,
  tone,
  loading,
}: {
  title: string
  value: string
  hint?: React.ReactNode
  tone?: "warning" | "alert"
  loading?: boolean
}) {
  return (
    <Card className="gap-1 py-4" data-testid={`stat-${title}`}>
      <CardContent className="px-4">
        <p className="text-sm text-muted-foreground">{title}</p>
        {loading ? (
          <Skeleton className="my-1 h-8 w-20" />
        ) : (
          <p className={cn("mt-1 text-2xl font-semibold tracking-tight tabular-nums", tone === "warning" && "text-warning", tone === "alert" && "text-destructive")}>
            {value}
          </p>
        )}
        <p className="mt-0.5 min-h-4 text-xs text-muted-foreground">{loading ? "" : hint}</p>
      </CardContent>
    </Card>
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
  empty = "Rien sur cette période.",
  testId,
}: {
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
        <CardTitle className="text-base">{title}</CardTitle>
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
                        <span className={cn("font-mono text-xs", s ? "shrink-0" : "truncate")} title={t.name}>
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
  if (list.length === 0) return <p className="text-sm text-muted-foreground">Rien sur cette période.</p>
  return (
    <ul className="-mx-2 space-y-0.5">
      {list.map((t) => {
        const line = (
          <>
            <span className="w-16 shrink-0 font-mono text-xs">{t.name}</span>
            <span className="h-2 flex-1 overflow-hidden rounded-full bg-muted" aria-hidden>
              <span className="block h-2 rounded-full bg-series-1" style={{ width: `${((t.count ?? 0) / top) * 100}%` }} />
            </span>
            <span className="w-16 shrink-0 text-right text-xs text-muted-foreground tabular-nums">{fmtCompact.format(t.count ?? 0)}</span>
            <span className="w-12 shrink-0 text-right text-xs tabular-nums">{share(t.count, total)}</span>
          </>
        )
        const cls = "flex items-center gap-3 rounded-md px-2 py-1 text-sm"
        return (
          <li key={t.name}>
            {linkOf ? (
              <Link
                to={linkOf(t)}
                className={cn(cls, "transition-colors hover:bg-muted/60 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none")}
                aria-label={`Voir les requêtes ${t.name} dans les journaux`}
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

/** Downloads rows as a CSV file (semicolons and decimal commas, as spreadsheets expect in French). */
export function downloadCsv(filename: string, header: string[], rows: (string | number | null | undefined)[][]) {
  const cell = (v: string | number | null | undefined) => {
    // Decimal comma, as the semicolon separator implies.
    const s = v === null || v === undefined ? "" : typeof v === "number" ? String(v).replace(".", ",") : v
    return /[";\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
  }
  const text = [header, ...rows].map((r) => r.map(cell).join(";")).join("\r\n")
  // BOM: spreadsheets then read the file as UTF-8.
  downloadBlob(filename, new Blob(["\ufeff", text], { type: "text/csv;charset=utf-8" }))
}
