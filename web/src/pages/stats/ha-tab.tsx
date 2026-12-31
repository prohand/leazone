import { ArrowLeftRight, Crown, Hourglass, Link2, Radar, Server, Timer } from "lucide-react"
import type { Stats, StatsHaNode } from "@/api/types"
import { TimeChart, colorClass, type ChartColor } from "@/components/time-chart"
import { Badge } from "@/components/ui/badge"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { fmtInt } from "@/lib/logs"
import { cn } from "@/lib/utils"
import { Kpi, when } from "./common"
import { LOCALE, PCT } from "@/lib/format"
import { t } from "@/lib/i18n"
import { serverText } from "@/lib/server-text"

/* High availability over the period: role of each node, peers and witness reachable, leases served, failovers. */

const pct = (v?: number | null) => (v === null || v === undefined ? "—" : `${v.toLocaleString(LOCALE, { maximumFractionDigits: 1 })}${PCT}`)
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
      <div className="ruled-grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5" data-testid="ha-kpis">
        <Kpi
          icon={ArrowLeftRight}
          title={t("Bascules")}
          value={fmtInt.format(fails.length)}
          hint={fails[0] ? t("dernière : {d}", { d: when(fails[0].at) }) : t("aucune sur la période")}
          tone={fails.length > 3 ? "warning" : undefined}
          loading={loading}
        />
        <Kpi
          icon={Link2}
          title={t("Pair joignable")}
          value={pct(self?.peerUpPct)}
          hint={t("vu depuis {n}", { n: self?.name || t("ce nœud") })}
          tone={(self?.peerUpPct ?? 100) < 99 ? "warning" : undefined}
          loading={loading}
        />
        <Kpi
          icon={Radar}
          title={t("Témoin joignable")}
          value={pct(witnessPct)}
          hint={t("mesuré par le nœud primaire")}
          tone={(witnessPct ?? 100) < 99 ? "warning" : undefined}
          loading={loading}
        />
        <Kpi
          icon={Timer}
          title={t("Baux actifs")}
          value={fmtInt.format(totalNow)}
          hint={nodes.map((n, k) => `${n.name} ${fmtInt.format(leasesNow[k])}`).join(" · ")}
          loading={loading}
        />
        <Kpi
          icon={Crown}
          title={t("Primaire")}
          value={nodes.length ? [...nodes].sort((a, b) => (b.primaryPct ?? 0) - (a.primaryPct ?? 0))[0].name || "—" : "—"}
          hint={t("{list} du temps", { list: nodes.map((n) => `${n.name} ${pct(n.primaryPct)}`).join(" · ") })}
          loading={loading}
        />
      </div>

      {noSample && s && (
        <Card className="py-4">
          <CardContent className="text-sm text-muted-foreground">
            {t("Pas encore de relevé de haute disponibilité sur cette période (un relevé par minute sur chaque nœud).")}
          </CardContent>
        </Card>
      )}

      <div className="grid gap-4 xl:grid-cols-2">
        <Card className="min-w-0 gap-4" data-testid="ha-leases-chart">
          <CardHeader>
            <CardTitle icon={Timer} className="text-base">{t("Baux servis par chaque nœud")}</CardTitle>
            <CardDescription>
              {bucket >= 86400
                ? t("Baux actifs donnés ou renouvelés en dernier par le nœud, en fin de journée. En partage 50/50, les courbes restent proches.")
                : t("Baux actifs donnés ou renouvelés en dernier par le nœud, en fin d'heure. En partage 50/50, les courbes restent proches.")}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {s && (
              <TimeChart points={points("leases")} series={series} bucketSeconds={bucket} mode="lines" height={220} label={t("Baux actifs servis par nœud")} />
            )}
          </CardContent>
        </Card>
        <Card className="min-w-0 gap-4" data-testid="ha-primary-chart">
          <CardHeader>
            <CardTitle icon={Hourglass} className="text-base">{t("Temps passé primaire")}</CardTitle>
            <CardDescription>{bucket >= 86400 ? t("Part de chaque journée où le nœud était primaire.") : t("Part de chaque heure où le nœud était primaire.")}</CardDescription>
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
                axisFormat={(v) => `${Math.round(v)}${PCT}`}
                label={t("Part du temps où chaque nœud était primaire")}
              />
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <Card className="min-w-0 gap-3" data-testid="ha-nodes">
          <CardHeader>
            <CardTitle icon={Server} className="text-base">{t("Nœuds sur la période")}</CardTitle>
            <CardDescription>{t("Relevés de chaque nœud, une fois par minute.")}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="-mx-2 overflow-x-auto">
              <table className="w-full min-w-[460px] text-sm">
                <thead className="text-xs text-muted-foreground">
                  <tr className="border-b">
                    <th className="px-2 py-2 text-left font-medium">{t("Nœud")}</th>
                    <th className="px-2 py-2 text-right font-medium">{t("Primaire")}</th>
                    <th className="px-2 py-2 text-right font-medium">{t("Pair joignable")}</th>
                    <th className="px-2 py-2 text-right font-medium" title={t("Mesuré quand le nœud était primaire")}>
                      {t("Témoin (comme primaire)")}
                    </th>
                    <th className="px-2 py-2 text-right font-medium">{t("Baux maintenant")}</th>
                  </tr>
                </thead>
                <tbody>
                  {nodes.map((n, k) => (
                    <tr key={n.id ?? k} className="border-b last:border-0">
                      <td className="px-2 py-2">
                        <div className="flex items-center gap-2">
                          <span className={cn("size-2.5 rounded-[3px]", colorClass[color(k)].bg)} aria-hidden />
                          <span className="font-medium">{n.name}</span>
                          {n.self && <Badge variant="outline">{t("ce nœud")}</Badge>}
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
            <CardTitle icon={ArrowLeftRight} className="text-base">{t("Bascules")}</CardTitle>
            <CardDescription>{t("Changements de primaire sur la période, la plus récente en haut.")}</CardDescription>
          </CardHeader>
          <CardContent>
            {fails.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("Aucune bascule sur la période.")}</p>
            ) : (
              <ol className="relative max-h-80 space-y-4 overflow-y-auto border-l pl-5">
                {fails.map((f) => (
                  <li key={`${f.epoch}-${f.nodeId}`} className="relative">
                    <span className="absolute top-1.5 -left-[25px] size-2.5 rounded-full bg-muted-foreground/40 ring-4 ring-card" aria-hidden />
                    <div className="text-sm">
                      <span className="font-medium">{f.name || f.nodeId}</span> {t("devient primaire")}
                    </div>
                    <div className="text-xs text-muted-foreground">
                      {when(f.at)} · {t("mandat {n}", { n: f.epoch ?? "" })}
                    </div>
                    {f.reason && <p className="mt-0.5 text-sm break-words">{serverText(f.reason)}</p>}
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
