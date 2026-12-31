import type { Stats, TopCount } from "@/api/types"
import type { ChartColor } from "@/components/time-chart"

/* Small computations of the dashboard. */

const HOUR = 3_600_000

/**
 * DNS totals of the last 24 h and of the 24 h before, to compare them. Null when
 * the day before is not whole (new server, emptied logs): a full day compared
 * with a few hours would always look like a sharp rise.
 */
export function dayTrend(s?: Stats) {
  const p = s?.previous
  if (!s?.dns || !p?.dns || !p.since || !p.from) return null
  if (new Date(p.since).getTime() > new Date(p.from).getTime() + HOUR) return null
  return { now: s.dns, before: p.dns }
}

// Same colour for a type whatever its rank, as long as it is one of the usual ones.
const typeColor: Record<string, ChartColor> = { A: 1, AAAA: 3, HTTPS: 4, PTR: 2 }
const NAMED = 4

export type TypePart = { name: string; count: number; color: ChartColor }

/** Query types with their colour in the ring: the first ones have their own, the others share the grey one. */
export function typeParts(items?: TopCount[]): TypePart[] {
  const list = (items ?? []).map((x) => ({ name: x.name ?? "", count: x.count ?? 0 }))
  const top = list.slice(0, NAMED)
  const free = Object.values(typeColor).filter((c) => !top.some((x) => typeColor[x.name] === c))
  return list.map((x, i) => ({ ...x, color: i < NAMED ? (typeColor[x.name] ?? free.shift() ?? 6) : 6 }))
}
