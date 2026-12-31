import * as React from "react"
import { axisWidth, bandLine } from "@/lib/chart-path"
import { compact, fmtInt } from "@/lib/logs"
import { cn } from "@/lib/utils"
import { LOCALE } from "@/lib/format"
import { t } from "@/lib/i18n"

/*
 * Time series chart for the statistics page: stacked areas, lines or stacked
 * bars over hourly or daily buckets. Hand-written SVG like QueryChart (no
 * chart library), sized in real pixels from a ResizeObserver so the text
 * never scales. Crosshair + tooltip on hover and with the arrow keys; the
 * values are also in a table under the chart. A null value is a gap.
 */

export type ChartColor = 1 | 2 | 3 | 4 | 5 | 6

/** Literal class names (Tailwind only generates what it sees). */
export const colorClass: Record<ChartColor, { stroke: string; fill: string; bg: string }> = {
  1: { stroke: "stroke-series-1", fill: "fill-series-1", bg: "bg-series-1" },
  2: { stroke: "stroke-series-2", fill: "fill-series-2", bg: "bg-series-2" },
  3: { stroke: "stroke-series-3", fill: "fill-series-3", bg: "bg-series-3" },
  4: { stroke: "stroke-series-4", fill: "fill-series-4", bg: "bg-series-4" },
  5: { stroke: "stroke-series-5", fill: "fill-series-5", bg: "bg-series-5" },
  6: { stroke: "stroke-series-6", fill: "fill-series-6", bg: "bg-series-6" },
}

export type ChartSeries = { key: string; label: string; color: ChartColor; dashed?: boolean }
export type ChartPoint = { t?: string } & Record<string, unknown>

const M = { top: 12, right: 16, bottom: 24 }

const hourFmt = new Intl.DateTimeFormat(LOCALE, { hour: "2-digit", minute: "2-digit" })
const dayFmt = new Intl.DateTimeFormat(LOCALE, { weekday: "short", day: "numeric" })
const dateFmt = new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "short" })
const fullDay = new Intl.DateTimeFormat(LOCALE, { weekday: "short", day: "numeric", month: "short" })

/** Label of a bucket in the tooltip and the table. */
export function bucketLabel(t: string | undefined, bucketSeconds: number): string {
  const d = new Date(t ?? "")
  if (Number.isNaN(d.getTime())) return ""
  if (bucketSeconds >= 86400) return fullDay.format(d)
  const end = new Date(d.getTime() + bucketSeconds * 1000)
  return `${fullDay.format(d)}, ${hourFmt.format(d)}–${hourFmt.format(end)}`
}

/** Rounded max and tick step for a 0-based axis (about 4 ticks). */
function niceScale(max: number, integer: boolean): { max: number; step: number } {
  if (max <= 0) return { max: integer ? 4 : 1, step: integer ? 1 : 0.25 }
  const raw = max / 4
  const pow = 10 ** Math.floor(Math.log10(raw))
  let step = [1, 2, 2.5, 5, 10].map((m) => m * pow).find((s) => s >= raw) ?? 10 * pow
  if (integer && step < 1) step = 1
  return { max: Math.ceil(max / step - 1e-9) * step, step }
}

function useWidth(ref: React.RefObject<HTMLDivElement | null>) {
  const [w, setW] = React.useState(0)
  React.useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    setW(el.clientWidth)
    const ro = new ResizeObserver((entries) => setW(Math.round(entries[0].contentRect.width)))
    ro.observe(el)
    return () => ro.disconnect()
  }, [ref])
  return w
}

const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null)

/** Colour of a series in the legend: two pieces when its line is dashed, as it shares its colour with another one. */
function Swatch({ series: { color, dashed } }: { series: ChartSeries }) {
  const { bg } = colorClass[color]
  if (!dashed) return <span className={cn("size-2.5 rounded-[3px]", bg)} />
  return (
    <span className="inline-flex gap-0.5">
      <span className={cn("h-2.5 w-1 rounded-[1px]", bg)} />
      <span className={cn("h-2.5 w-1 rounded-[1px]", bg)} />
    </span>
  )
}

export function TimeChart({
  points,
  series,
  bucketSeconds,
  mode = "area",
  height = 240,
  format = (v) => fmtInt.format(v),
  axisFormat = compact,
  maxValue,
  label,
  valuesCaption,
  showTotal,
  decimals,
}: {
  points: ChartPoint[]
  series: ChartSeries[]
  bucketSeconds: number
  /** "area" and "bars" are stacked; "lines" are not. */
  mode?: "area" | "lines" | "bars"
  height?: number
  format?: (v: number) => string
  axisFormat?: (v: number) => string
  /** Fixed top of the axis (e.g. 100 for percentages). */
  maxValue?: number
  label: string
  valuesCaption?: string
  /** Adds the total of the series to the tooltip and the table. */
  showTotal?: boolean
  /** Values are not counts (ticks may be fractional, e.g. milliseconds). */
  decimals?: boolean
}) {
  const boxRef = React.useRef<HTMLDivElement>(null)
  const width = useWidth(boxRef)
  const [hover, setHover] = React.useState<number | null>(null)
  const stacked = mode !== "lines"
  const n = points.length
  const innerH = height - M.top - M.bottom
  const base = M.top + innerH

  // Cumulated tops for stacked modes.
  const tops = React.useMemo(
    () =>
      points.map((p) => {
        let acc = 0
        return series.map((s) => {
          const v = num(p[s.key])
          if (!stacked) return v
          acc += v ?? 0
          return acc
        })
      }),
    [points, series, stacked],
  )
  const dataMax = Math.max(0, ...tops.flatMap((row) => row.map((v) => v ?? 0)))
  const { max, step } = maxValue ? { max: maxValue, step: maxValue / 4 } : niceScale(dataMax, !decimals)
  const ticks: number[] = []
  for (let t = 0; t <= max + step / 2; t += step) ticks.push(t)
  const left = axisWidth(ticks.map(axisFormat))
  const innerW = Math.max(0, width - left - M.right)
  const band = n > 0 ? innerW / n : 0
  const x = (i: number) => (mode === "bars" ? left + (i + 0.5) * band : left + (n <= 1 ? innerW / 2 : (i / (n - 1)) * innerW))
  const y = (v: number) => M.top + innerH - (Math.min(v, max) / max) * innerH

  // X labels: day starts (hourly buckets over several days), every 3 hours
  // (one day), every day/week (daily buckets); thinned so they never touch.
  const xLabels = React.useMemo(() => {
    const cand: number[] = []
    const dates = points.map((p) => new Date(p.t ?? ""))
    dates.forEach((d, i) => {
      if (Number.isNaN(d.getTime())) return
      if (bucketSeconds >= 86400) cand.push(i)
      else if (n > 30) d.getHours() === 0 && cand.push(i)
      else d.getHours() % 3 === 0 && cand.push(i)
    })
    const minGap = 70
    const every = Math.max(1, Math.ceil((minGap * cand.length) / Math.max(1, innerW)))
    return cand.filter((_, k) => k % every === 0)
  }, [points, bucketSeconds, n, innerW])
  const xText = (i: number) => {
    const d = new Date(points[i]?.t ?? "")
    if (bucketSeconds >= 86400) return dateFmt.format(d)
    return n > 30 ? dayFmt.format(d) : hourFmt.format(d)
  }

  const path = (k: number) => {
    if (stacked) return bandLine(tops as number[][], k, x, y)
    let d = ""
    let pen = false
    tops.forEach((row, i) => {
      const v = row[k]
      if (v === null) {
        pen = false
        return
      }
      d += `${pen ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`
      pen = true
    })
    return d
  }
  const areaPath = (k: number) => {
    if (n < 2) return ""
    const up = tops.map((row, i) => `${i === 0 ? "M" : "L"}${x(i).toFixed(1)},${y(row[k] ?? 0).toFixed(1)}`).join("")
    const down = tops
      .map((row, i) => `L${x(i).toFixed(1)},${(k === 0 ? base : y(row[k - 1] ?? 0)).toFixed(1)}`)
      .reverse()
      .join("")
    return `${up}${down}Z`
  }

  const indexAt = (clientX: number, rect: DOMRect) => {
    if (n === 0) return null
    const px = clientX - rect.left - left
    const i = mode === "bars" ? Math.floor(px / Math.max(1, band)) : Math.round((px / Math.max(1, innerW)) * (n - 1))
    return Math.max(0, Math.min(n - 1, i))
  }
  const onKey = (e: React.KeyboardEvent) => {
    if (n === 0) return
    const cur = hover ?? n - 1
    if (e.key === "ArrowLeft") setHover(Math.max(0, cur - 1))
    else if (e.key === "ArrowRight") setHover(Math.min(n - 1, cur + 1))
    else if (e.key === "Home") setHover(0)
    else if (e.key === "End") setHover(n - 1)
    else if (e.key === "Escape") setHover(null)
    else return
    e.preventDefault()
  }

  const h = hover !== null && hover < n ? points[hover] : null
  const hx = hover !== null ? x(hover) : 0
  const tipLeft = hx > width / 2
  const total = (p: ChartPoint) => series.reduce((a, s) => a + (num(p[s.key]) ?? 0), 0)

  return (
    <div className="space-y-3">
      <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground" aria-hidden>
        {series.map((s) => (
          <li key={s.key} className="inline-flex items-center gap-1.5">
            <Swatch series={s} />
            {s.label}
          </li>
        ))}
      </ul>
      <div ref={boxRef} className="relative w-full" style={{ height }}>
        {width > 0 && (
          <svg
            width={width}
            height={height}
            role="img"
            tabIndex={0}
            aria-label={t("{l}. Flèches gauche et droite pour lire les valeurs.", { l: label })}
            className="block touch-pan-y rounded-md outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50"
            onPointerMove={(e) => setHover(indexAt(e.clientX, e.currentTarget.getBoundingClientRect()))}
            onPointerDown={(e) => setHover(indexAt(e.clientX, e.currentTarget.getBoundingClientRect()))}
            onPointerLeave={(e) => e.pointerType === "mouse" && setHover(null)}
            onKeyDown={onKey}
            onFocus={() => setHover((v) => v ?? (n > 0 ? n - 1 : null))}
            onBlur={() => setHover(null)}
          >
            {ticks.map((t) => (
              <g key={t}>
                <line x1={left} x2={width - M.right} y1={y(t)} y2={y(t)} className="stroke-border" strokeWidth={1} shapeRendering="crispEdges" />
                <text x={left - 8} y={y(t)} dy="0.32em" textAnchor="end" className="fill-muted-foreground text-[11px] tabular-nums">
                  {axisFormat(t)}
                </text>
              </g>
            ))}
            {xLabels.map((i) => (
              <text
                key={i}
                x={Math.max(left, Math.min(width - M.right, x(i)))}
                y={height - 6}
                textAnchor={x(i) - 30 < left ? "start" : x(i) + 30 > width - M.right ? "end" : "middle"}
                className="fill-muted-foreground text-[11px] tabular-nums"
              >
                {xText(i)}
              </text>
            ))}
            {h && mode === "bars" && (
              <rect x={x(hover!) - band / 2} y={M.top} width={band} height={innerH} className="fill-muted" pointerEvents="none" />
            )}
            {mode === "bars" &&
              series.map((s, k) => (
                <g key={s.key} data-series={s.key} className={colorClass[s.color].fill}>
                  {tops.map((row, i) => {
                    const top = row[k] ?? 0
                    const bottom = k === 0 ? 0 : (row[k - 1] ?? 0)
                    if (top - bottom <= 0) return null
                    const w = Math.max(1, Math.min(band * 0.7, 28))
                    return <rect key={i} x={x(i) - w / 2} y={y(top)} width={w} height={Math.max(0.5, y(bottom) - y(top))} rx={1.5} />
                  })}
                </g>
              ))}
            {mode !== "bars" &&
              n > 1 &&
              series.map((s, k) => (
                <g key={s.key} data-series={s.key}>
                  {mode === "area" && <path d={areaPath(k)} className={colorClass[s.color].fill} fillOpacity={0.18} />}
                  <path
                    d={path(k)}
                    className={colorClass[s.color].stroke}
                    fill="none"
                    strokeWidth={mode === "lines" ? 2 : 1.5}
                    strokeDasharray={s.dashed ? "5 4" : undefined}
                    strokeLinejoin="round"
                    strokeLinecap="round"
                  />
                </g>
              ))}
            {h && mode !== "bars" && (
              <g pointerEvents="none">
                <line x1={hx} x2={hx} y1={M.top} y2={base} className="stroke-muted-foreground/60" strokeWidth={1} />
                {series.map((s, k) => {
                  const v = tops[hover!][k]
                  return v === null ? null : <circle key={s.key} cx={hx} cy={y(v)} r={3.5} className={cn(colorClass[s.color].fill, "stroke-card")} strokeWidth={2} />
                })}
              </g>
            )}
          </svg>
        )}
        {h && (
          <div
            role="status"
            className="pointer-events-none absolute top-2 z-10 min-w-40 rounded-md border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md"
            style={tipLeft ? { right: width - hx + 12 } : { left: hx + 12 }}
          >
            <div className="mb-1 font-medium text-muted-foreground tabular-nums">{bucketLabel(h.t, bucketSeconds)}</div>
            <ul className="space-y-0.5">
              {[...series].reverse().map((s) => {
                const v = num(h[s.key])
                return (
                  <li key={s.key} className="flex items-center gap-2">
                    <span className={cn("h-0.5 w-3 rounded-full", colorClass[s.color].bg)} aria-hidden />
                    <span className="font-semibold tabular-nums">{v === null ? "—" : format(v)}</span>
                    <span className="text-muted-foreground">{s.label.toLowerCase()}</span>
                  </li>
                )
              })}
              {showTotal && (
                <li className="mt-1 border-t pt-1 font-semibold tabular-nums">
                  {format(total(h))} <span className="font-normal text-muted-foreground">{t("au total")}</span>
                </li>
              )}
            </ul>
          </div>
        )}
      </div>
      {n > 0 && (
        <details className="group text-xs">
          <summary className="w-fit cursor-pointer text-muted-foreground select-none hover:text-foreground">{t("Voir les valeurs")}</summary>
          <div className="mt-2 max-h-56 overflow-auto rounded-md border">
            <table className="w-full text-left tabular-nums">
              <caption className="sr-only">{valuesCaption ?? label}</caption>
              <thead className="sticky top-0 bg-muted text-muted-foreground">
                <tr>
                  <th className="px-3 py-1.5 font-medium">{bucketSeconds >= 86400 ? t("Jour") : t("Heure")}</th>
                  {series.map((s) => (
                    <th key={s.key} className="px-3 py-1.5 text-right font-medium">
                      {s.label}
                    </th>
                  ))}
                  {showTotal && <th className="px-3 py-1.5 text-right font-medium">{t("Total")}</th>}
                </tr>
              </thead>
              <tbody>
                {[...points].reverse().map((p) => (
                  <tr key={p.t} className="border-t">
                    <td className="px-3 py-1 whitespace-nowrap">{bucketLabel(p.t, bucketSeconds)}</td>
                    {series.map((s) => {
                      const v = num(p[s.key])
                      return (
                        <td key={s.key} className="px-3 py-1 text-right">
                          {v === null ? "—" : format(v)}
                        </td>
                      )
                    })}
                    {showTotal && <td className="px-3 py-1 text-right font-medium">{format(total(p))}</td>}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </div>
  )
}

/** Small trend line (no axis); null values are gaps. */
export function Sparkline({ values, color = 1, className }: { values: (number | null)[]; color?: ChartColor; className?: string }) {
  const W = 120
  const H = 28
  const nums = values.filter((v): v is number => v !== null)
  if (nums.length < 2) return <span className={cn("block h-7 text-xs text-muted-foreground", className)}>—</span>
  const lo = Math.min(...nums)
  const hi = Math.max(...nums)
  let d = ""
  let pen = false
  values.forEach((v, i) => {
    if (v === null) {
      pen = false
      return
    }
    const px = (i / (values.length - 1)) * W
    const py = H - 2 - ((v - lo) / (hi - lo || 1)) * (H - 4)
    d += `${pen ? "L" : "M"}${px.toFixed(1)},${py.toFixed(1)}`
    pen = true
  })
  return (
    <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className={cn("block h-7 w-full", className)} aria-hidden>
      <path d={d} fill="none" className={colorClass[color].stroke} strokeWidth={1.5} vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
    </svg>
  )
}

/** Ring split in parts (e.g. response codes), the total in the middle. */
export function Donut({ parts, total, caption }: { parts: { value: number; color: ChartColor; label: string }[]; total: string; caption: string }) {
  const r = 52
  const c = 2 * Math.PI * r
  const sum = parts.reduce((a, p) => a + p.value, 0)
  let off = 0
  return (
    <svg viewBox="0 0 140 140" className="size-36 shrink-0" role="img" aria-label={`${caption} : ${parts.map((p) => `${p.label} ${p.value}`).join(", ")}`}>
      <circle cx={70} cy={70} r={r} fill="none" className="stroke-muted" strokeWidth={18} />
      {sum > 0 &&
        parts.map((p) => {
          const len = (c * p.value) / sum
          const el = (
            <circle
              key={p.label}
              cx={70}
              cy={70}
              r={r}
              fill="none"
              className={colorClass[p.color].stroke}
              strokeWidth={18}
              strokeDasharray={`${Math.max(len - (parts.length > 1 ? 1.5 : 0), Math.min(len, 1.5))} ${c}`}
              strokeDashoffset={-off}
              transform="rotate(-90 70 70)"
            />
          )
          off += len
          return el
        })}
      <text x={70} y={68} textAnchor="middle" className="fill-foreground text-[18px] font-semibold">
        {total}
      </text>
      <text x={70} y={86} textAnchor="middle" className="fill-muted-foreground text-[10px]">
        {caption}
      </text>
    </svg>
  )
}
