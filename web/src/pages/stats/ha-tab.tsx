import type { Stats, StatsHaNode } from "@/api/types"
import { TimeChart, colorClass, type ChartColor } from "@/components/time-chart"
import { Badge } from "@/components/ui/badge"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { fmtInt } from "@/lib/logs"
import { cn } from "@/lib/utils"
import { Kpi, when } from "./common"
import { LOCALE } from "@/lib/format"

/* High availability over the period: role of each node, peers and witness reachable, leases served, failovers. */

const pct = (v?: number | null) => (v === null || v === undefined ? "—" : `${v.toLocaleString(LOCALE, { maximumFractionDigits: 1 })} %`)
const nodeColors: ChartColor[] = [1, 4, 3, 2, 5]

export function HaStats({ s, loading }: { s?: Stats; loading: boolean }) {
  const nodes = s?.ha ?? []
  const bucket = s?.bucketSeconds ?? 3600
  const self = nodes.find((n) => n.self) ?? nodes[0]
  const color = (i: number) => nodeColors[i % nodeColors.length]
  const fails = s?.failovers ?? []
  // Leases now: the last point with a value, for each node.
  const lastLeases = (n: StatsHaNode) => [...(n.series ?? [])].reverse().find((p) => p.leases !== null && p.leases !== undefined)
  const leasesNow = nodes.map((n) => lastLeases(n)?.leases ?? 0)
  const totalNow = Math.max(0, ...nodes.map((n) => lastLeases(n)?.total ?? 0))
  const noSample = nodes.every((n) => !n.samples)
  // The primary of each moment renews the witness lease: add up the samples taken as primary.
  const prim = nodes.reduce((a, n) => a + (n.primary ?? 0), 0)
  const witnessPct = prim ? Math.round((nodes.reduce((a, n) => a + (n.pw ?? 0), 0) * 1000) / prim) / 10 : null

  const points = (key: "leases" | "primaryPct") =>
    (nodes[0]?.series ?? []).map((p, i) => {
      const out: Record<string, unknown> = { t: p.t }
      nodes.forEach((n, k) => (out[`n${k}`] = n.series?.[i]?.[key] ?? null))
      return out
    })
  const series = nodes.map((n, k) => ({ key: `n${k}`, label: n.name || n.id || "?", color: color(k) }))
  const primaryOver = points("primaryPct").some((p) => series.reduce((a, x) => a + ((p[x.key] as number | null) ?? 0), 0) > 100)

  return (
    <div className="space-y-6">
      <div className="grid gap-4 sm:grid-cols-3 xl:grid-cols-5" data-testid="ha-kpis">
        <Kpi
          title="Bascules"
          value={fmtInt.format(fails.length)}
          hint={fails[0] ? `dernière : ${when(fails[0].at)}` : "aucune sur la période"}
          tone={fails.length > 3 ? "warning" : undefined}
          loading={loading}
        />
        <Kpi
          title="Pair joignable"
          value={pct(self?.peerUpPct)}
          hint={`vu depuis ${self?.name || "ce nœud"}`}
          tone={(self?.peerUpPct ?? 100) < 99 ? "warning" : undefined}
          loading={loading}
        />
        <Kpi
          title="Témoin joignable"
          value={pct(witnessPct)}
          hint="mesuré par le nœud primaire"
          tone={(witnessPct ?? 100) < 99 ? "warning" : undefined}
          loading={loading}
        />
        <Kpi
          title="Baux actifs"
          value={fmtInt.format(totalNow)}
          hint={nodes.map((n, k) => `${n.name} ${fmtInt.format(leasesNow[k])}`).join(" · ")}
          loading={loading}
        />
        <Kpi
          title="Primaire"
          value={nodes.length ? [...nodes].sort((a, b) => (b.primaryPct ?? 0) - (a.primaryPct ?? 0))[0].name || "—" : "—"}
          hint={nodes.map((n) => `${n.name} ${pct(n.primaryPct)}`).join(" · ") + " du temps"}
          loading={loading}
        />
      </div>

      {noSample && s && (
        <Card className="py-4">
          <CardContent className="text-sm text-muted-foreground">
            Pas encore de relevé de haute disponibilité sur cette période (un relevé par minute sur chaque nœud).
          </CardContent>
        </Card>
      )}

      <div className="grid gap-4 xl:grid-cols-2">
        <Card className="min-w-0 gap-4" data-testid="ha-leases-chart">
          <CardHeader>
            <CardTitle className="text-base">Baux servis par chaque nœud</CardTitle>
            <CardDescription>
              Baux actifs donnés ou renouvelés en dernier par le nœud, en fin de {bucket >= 86400 ? "journée" : "d'heure"}. En partage 50/50, les
              courbes restent proches.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {s && (
              <TimeChart points={points("leases")} series={series} bucketSeconds={bucket} mode="lines" height={220} label="Baux actifs servis par nœud" />
            )}
          </CardContent>
        </Card>
        <Card className="min-w-0 gap-4" data-testid="ha-primary-chart">
          <CardHeader>
            <CardTitle className="text-base">Temps passé primaire</CardTitle>
            <CardDescription>Part de chaque {bucket >= 86400 ? "journée" : "heure"} où le nœud était primaire.</CardDescription>
          </CardHeader>
          <CardContent>
            {s && (
              <TimeChart
                points={points("primaryPct")}
                series={series}
                bucketSeconds={bucket}
                mode={bucket >= 86400 ? "bars" : "area"}
                height={220}
                // 100 % in all, unless both nodes were primary in the same bucket (a failover in that hour).
                maxValue={primaryOver ? undefined : 100}
                format={(v) => pct(v)}
                axisFormat={(v) => `${Math.round(v)} %`}
                label="Part du temps où chaque nœud était primaire"
              />
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <Card className="min-w-0 gap-3" data-testid="ha-nodes">
          <CardHeader>
            <CardTitle className="text-base">Nœuds sur la période</CardTitle>
            <CardDescription>Relevés de chaque nœud, une fois par minute.</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="-mx-2 overflow-x-auto">
              <table className="w-full min-w-[460px] text-sm">
                <thead className="text-xs text-muted-foreground">
                  <tr className="border-b">
                    <th className="px-2 py-2 text-left font-medium">Nœud</th>
                    <th className="px-2 py-2 text-right font-medium">Primaire</th>
                    <th className="px-2 py-2 text-right font-medium">Pair joignable</th>
                    <th className="px-2 py-2 text-right font-medium" title="Mesuré quand le nœud était primaire">
                      Témoin (comme primaire)
                    </th>
                    <th className="px-2 py-2 text-right font-medium">Baux maintenant</th>
                  </tr>
                </thead>
                <tbody>
                  {nodes.map((n, k) => (
                    <tr key={n.id ?? k} className="border-b last:border-0">
                      <td className="px-2 py-2">
                        <div className="flex items-center gap-2">
                          <span className={cn("size-2.5 rounded-[3px]", colorClass[color(k)].bg)} aria-hidden />
                          <span className="font-medium">{n.name}</span>
                          {n.self && <Badge variant="outline">ce nœud</Badge>}
                        </div>
                      </td>
                      <td className="px-2 py-2 text-right tabular-nums">{pct(n.primaryPct)}</td>
                      <td className={cn("px-2 py-2 text-right tabular-nums", (n.peerUpPct ?? 100) < 99 && "text-warning")}>{pct(n.peerUpPct)}</td>
                      <td className={cn("px-2 py-2 text-right tabular-nums", (n.witnessPct ?? 100) < 99 && "text-warning")}>{pct(n.witnessPct)}</td>
                      <td className="px-2 py-2 text-right tabular-nums">
                        {fmtInt.format(leasesNow[k])}
                        {totalNow > 0 && <span className="ml-1 text-xs text-muted-foreground">({pct((leasesNow[k] / totalNow) * 100)})</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
        <Card className="min-w-0 gap-3" data-testid="ha-failovers">
          <CardHeader>
            <CardTitle className="text-base">Bascules</CardTitle>
            <CardDescription>Changements de primaire sur la période, la plus récente en haut.</CardDescription>
          </CardHeader>
          <CardContent>
            {fails.length === 0 ? (
              <p className="text-sm text-muted-foreground">Aucune bascule sur la période.</p>
            ) : (
              <ol className="relative max-h-80 space-y-4 overflow-y-auto border-l pl-5">
                {fails.map((f) => (
                  <li key={`${f.epoch}-${f.nodeId}`} className="relative">
                    <span className="absolute top-1.5 -left-[25px] size-2.5 rounded-full bg-muted-foreground/40 ring-4 ring-card" aria-hidden />
                    <div className="text-sm">
                      <span className="font-medium">{f.name || f.nodeId}</span> devient primaire
                    </div>
                    <div className="text-xs text-muted-foreground">
                      {when(f.at)} · mandat {f.epoch}
                    </div>
                    {f.reason && <p className="mt-0.5 text-sm break-words">{f.reason}</p>}
                  </li>
                ))}
              </ol>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
