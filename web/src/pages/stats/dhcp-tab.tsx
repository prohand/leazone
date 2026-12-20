import { Link } from "react-router"
import type { Stats, StatsScope } from "@/api/types"
import { UsageBar, usageTone, usageToneClass } from "@/components/dhcp"
import { Sparkline, TimeChart, colorClass, type ChartColor } from "@/components/time-chart"
import { Badge } from "@/components/ui/badge"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { fmtInt } from "@/lib/logs"
import { cn } from "@/lib/utils"
import { Kpi, deltaPct, share } from "./common"
import { LOCALE } from "@/lib/format"

const pct = (used?: number | null, size?: number | null) => (used === null || used === undefined || !size ? null : Math.round((used / size) * 1000) / 10)
const fmtPct = (v: number) => `${v.toLocaleString(LOCALE, { maximumFractionDigits: 1 })} %`

export function DhcpStats({ s, loading }: { s?: Stats; loading: boolean }) {
  const t = s?.dhcp?.totals
  const bucket = s?.bucketSeconds ?? 3600
  const scopes = s?.scopes ?? []
  const used = scopes.reduce((a, x) => a + (x.used ?? 0), 0)
  const size = scopes.reduce((a, x) => a + (x.size ?? 0), 0)
  const requests = (t?.ack ?? 0) + (t?.nak ?? 0)
  const p = s?.previous?.since ? s.previous.dhcp : undefined
  const history = new Map((s?.dhcp?.scopes ?? []).map((h) => [h.id, h.series ?? []]))
  // The 5 fullest scopes get a line in the chart (5 colours), in name order
  // so a scope keeps its colour; the table shows the same colour.
  const charted = [...scopes]
    .sort((a, b) => (b.percent ?? 0) - (a.percent ?? 0))
    .slice(0, 5)
    .sort((a, b) => (a.name ?? "").localeCompare(b.name ?? "", LOCALE, { numeric: true }))
  const lineColor = new Map(charted.map((sc, i) => [sc.id, (i + 1) as ChartColor]))
  const times = (s?.dhcp?.series ?? []).map((p) => p.t)
  const usagePoints = times.map((tt, i) => {
    const p: Record<string, unknown> = { t: tt }
    for (const sc of charted) {
      const h = history.get(sc.id)?.[i]
      p[sc.id ?? ""] = pct(h?.used, h?.size)
    }
    return p
  })

  return (
    <div className="space-y-6">
      <div className="grid gap-4 sm:grid-cols-3 xl:grid-cols-6" data-testid="dhcp-kpis">
        <Kpi
          title="Adresses utilisées"
          value={size ? share(used, size) : "—"}
          hint={size ? `${fmtInt.format(used)} sur ${fmtInt.format(size)} maintenant` : "aucune étendue"}
          loading={loading}
        />
        <Kpi
          title="Attributions"
          value={fmtInt.format(t?.ack ?? 0)}
          hint="baux donnés ou renouvelés (ACK)"
          delta={deltaPct(t?.ack ?? 0, p?.ack)}
          loading={loading}
        />
        <Kpi title="Offres" value={fmtInt.format(t?.offer ?? 0)} hint="réponses aux DISCOVER (OFFER)" delta={deltaPct(t?.offer ?? 0, p?.offer)} loading={loading} />
        <Kpi
          title="Refus (NAK)"
          value={fmtInt.format(t?.nak ?? 0)}
          hint={requests ? `${share(t?.nak, requests)} des demandes` : "adresse demandée refusée"}
          tone={requests && (t?.nak ?? 0) / requests >= 0.05 ? "warning" : undefined}
          delta={deltaPct(t?.nak ?? 0, p?.nak, "down")}
          loading={loading}
        />
        <Kpi
          title="Conflits (DECLINE)"
          value={fmtInt.format(t?.decline ?? 0)}
          hint="adresse déjà utilisée sur le réseau"
          tone={(t?.decline ?? 0) > 0 ? "warning" : undefined}
          delta={deltaPct(t?.decline ?? 0, p?.decline, "down")}
          loading={loading}
        />
        <Kpi title="Ignorées" value={fmtInt.format(t?.ignored ?? 0)} hint="pas d'étendue ou trop de demandes" loading={loading} />
      </div>

      <Card className="gap-4" data-testid="dhcp-events-chart">
        <CardHeader>
          <CardTitle>Événements DHCP</CardTitle>
          <CardDescription>Par {bucket >= 86400 ? "jour" : "heure"} et par type, sur ce nœud.</CardDescription>
        </CardHeader>
        <CardContent>
          {s && (
            <TimeChart
              points={(s.dhcp?.series ?? []).map((p) => ({ ...p, ended: (p.release ?? 0) + (p.expire ?? 0) }))}
              series={[
                { key: "ack", label: "Attributions", color: 3 },
                { key: "offer", label: "Offres", color: 1 },
                { key: "ended", label: "Libérés / expirés", color: 4 },
                { key: "nak", label: "Refus", color: 2 },
                { key: "decline", label: "Conflits", color: 5 },
              ]}
              bucketSeconds={bucket}
              mode="bars"
              height={240}
              label="Événements DHCP par type"
              showTotal
            />
          )}
        </CardContent>
      </Card>

      <Card className="gap-4" data-testid="dhcp-usage">
        <CardHeader>
          <CardTitle>Remplissage des étendues</CardTitle>
          <CardDescription>
            Part des adresses utilisées, la plus haute de chaque {bucket >= 86400 ? "jour" : "heure"}
            {scopes.length > 5 ? " (les 5 étendues les plus pleines)" : ""}.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          {scopes.length === 0 ? (
            <p className="text-sm text-muted-foreground">Aucune étendue DHCP.</p>
          ) : (
            <>
              {s && (
                <TimeChart
                  points={usagePoints}
                  series={charted.map((sc) => ({ key: sc.id ?? "", label: sc.name ?? "", color: lineColor.get(sc.id) ?? 1 }))}
                  bucketSeconds={bucket}
                  mode="lines"
                  height={220}
                  maxValue={100}
                  format={fmtPct}
                  axisFormat={(v) => `${v} %`}
                  label="Remplissage des étendues DHCP"
                />
              )}
              <ScopeTable scopes={scopes} history={history} bucket={bucket} lineColor={lineColor} />
            </>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

function ScopeTable({
  scopes,
  history,
  bucket,
  lineColor,
}: {
  scopes: StatsScope[]
  lineColor: Map<string | undefined, ChartColor>
  history: Map<string | undefined, { used?: number | null; size?: number | null }[]>
  bucket: number
}) {
  return (
    <div className="-mx-2 overflow-x-auto">
      <table className="w-full min-w-[640px] text-sm">
        <thead className="text-xs text-muted-foreground">
          <tr className="border-b">
            <th className="px-2 py-2 text-left font-medium">Étendue</th>
            <th className="px-2 py-2 text-left font-medium">VLAN</th>
            <th className="px-2 py-2 text-right font-medium">Utilisées</th>
            <th className="w-[22%] px-2 py-2 text-left font-medium">Maintenant</th>
            <th className="px-2 py-2 text-right font-medium">Maximum</th>
            <th className="w-[18%] px-2 py-2 text-left font-medium">Tendance</th>
          </tr>
        </thead>
        <tbody>
          {scopes.map((sc) => {
            const values = (history.get(sc.id) ?? []).map((h) => pct(h.used, h.size))
            const peak = Math.max(-1, ...values.filter((v): v is number => v !== null))
            const tone = sc.alert ? "alert" : usageTone(sc.percent, sc.alertThreshold || 80)
            const toneColor: ChartColor = tone === "alert" ? 5 : tone === "warning" ? 2 : 3
            return (
              <tr key={sc.id} className="border-b last:border-0">
                <td className="px-2 py-2">
                  <div className="flex items-center gap-2">
                    {lineColor.has(sc.id) ? (
                      <span className={cn("size-2.5 shrink-0 rounded-[3px]", colorClass[lineColor.get(sc.id)!].bg)} title="Couleur dans le graphe" />
                    ) : (
                      <span className="size-2.5 shrink-0" />
                    )}
                    <Link to={`/dhcp/leases?scope=${encodeURIComponent(sc.id ?? "")}`} className="hover:underline">
                      {sc.name}
                    </Link>
                  </div>
                  <div className="pl-4.5 font-mono text-xs text-muted-foreground">{sc.network}</div>
                </td>
                <td className="px-2 py-2">{sc.vlanId ? <Badge variant="outline">VLAN {sc.vlanId}</Badge> : <span className="text-muted-foreground">—</span>}</td>
                <td className="px-2 py-2 text-right tabular-nums">
                  {fmtInt.format(sc.used ?? 0)} / {fmtInt.format(sc.size ?? 0)}
                </td>
                <td className="px-2 py-2">
                  <div className="flex items-center gap-2">
                    <UsageBar percent={sc.percent} alert={sc.alert} threshold={sc.alertThreshold} label={`Remplissage de ${sc.name}`} />
                    <span className={cn("w-12 shrink-0 text-right text-xs tabular-nums", usageToneClass[tone].text)}>{fmtPct(sc.percent ?? 0)}</span>
                  </div>
                </td>
                <td className="px-2 py-2 text-right text-xs tabular-nums">{peak >= 0 ? fmtPct(peak) : "—"}</td>
                <td className="px-2 py-2" title={`Une valeur par ${bucket >= 86400 ? "jour" : "heure"}`}>
                  <Sparkline values={values} color={toneColor} />
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
