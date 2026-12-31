import {
  ChartArea,
  ChartLine,
  ChartPie,
  Forward,
  Gauge,
  Globe,
  MonitorSmartphone,
  SearchX,
  Shapes,
  ShieldBan,
  TrendingUp,
  TriangleAlert,
  Zap,
} from "lucide-react"
import type { Stats } from "@/api/types"
import { Donut, TimeChart, colorClass, type ChartColor, type ChartSeries } from "@/components/time-chart"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { countLabel } from "@/lib/dhcp"
import { fmtInt, formatRate } from "@/lib/logs"
import { cn } from "@/lib/utils"
import { DeviceIcon } from "@/components/device-icon"
import { SiteLogo } from "@/components/site-logo"
import { ForwarderHealth } from "@/components/forwarder-health"
import { Kpi, ShareBars, TopList, deltaPct, deltaPts, fmtCompact, ms, ratio, share, when } from "./common"
import { t } from "@/lib/i18n"
import { LOCALE, PCT } from "@/lib/format"

const rcodeColor: Record<string, ChartColor> = { NOERROR: 3, NXDOMAIN: 2, SERVFAIL: 5, REFUSED: 4 }

export function DnsStats({ s, loading }: { s?: Stats; loading: boolean }) {
  const d = s?.dns
  const q = d?.queries ?? 0
  const bucket = s?.bucketSeconds ?? 3600
  const hours = s ? (new Date(s.to ?? "").getTime() - new Date(s.from ?? "").getTime()) / 1000 : 0
  const hasBlocked = (d?.blocked ?? 0) > 0 || (d?.topBlocked?.length ?? 0) > 0
  const origin: ChartSeries[] = [
    { key: "cached", label: "Cache", color: 3 },
    ...(d?.stale ? [{ key: "stale", label: t("Cache périmé"), color: 3 as const, dashed: true }] : []),
    { key: "local", label: t("Zones locales"), color: 1 },
    { key: "forwarded", label: t("Redirecteurs"), color: 4 },
    ...(hasBlocked ? [{ key: "blocked", label: t("Bloquées"), color: 2 as const }] : []),
    ...((d?.safeSearch ?? 0) > 0 ? [{ key: "safeSearch", label: t("Recherche sécurisée"), color: 6 as const }] : []),
    { key: "other", label: t("Refusées / erreurs"), color: 5 },
  ]
  const nxPct = ratio(d?.nxdomain, q)
  const failPct = ratio(d?.failed, q)
  const logsPeriod = s?.period === "24h" ? "24h" : "7d"
  // Comparison with the period just before (only when it has data).
  const p = s?.previous?.since ? s.previous.dns : undefined
  const pq = p?.queries

  return (
    <div className="space-y-6">
      <div className="ruled-grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6" data-testid="dns-kpis">
        <Kpi
          icon={Globe}
          title={t("Requêtes")}
          value={fmtCompact.format(q)}
          hint={hours > 0 ? t("{r} /s en moyenne", { r: formatRate(q / hours) }) : undefined}
          delta={deltaPct(q, pq)}
          loading={loading}
        />
        <Kpi
          icon={TrendingUp}
          title={t("Pic horaire")}
          value={d?.peakAt ? `${formatRate(d.peakQps ?? 0)} /s` : "—"}
          hint={d?.peakAt ? t("heure du {d}", { d: when(d.peakAt) }) : t("pas de données")}
          delta={d?.peakAt ? deltaPct(d.peakQps, p?.peakQps) : null}
          loading={loading}
        />
        <Kpi
          icon={Zap}
          title={t("Taux de cache")}
          value={share(d?.cached, q)}
          hint={q ? t("local {l} · redirecteurs {f}", { l: share(d?.local, q), f: share(d?.forwarded, q) }) : undefined}
          delta={deltaPts(d?.cached, q, p?.cached, pq, "up")}
          loading={loading}
        />
        <Kpi
          icon={SearchX}
          title="NXDOMAIN"
          value={share(d?.nxdomain, q)}
          hint={countLabel(d?.nxdomain ?? 0, t("nom inexistant"), t("noms inexistants"))}
          tone={nxPct >= 10 ? "warning" : undefined}
          delta={deltaPts(d?.nxdomain, q, p?.nxdomain, pq, "down")}
          loading={loading}
        />
        <Kpi
          icon={TriangleAlert}
          title={t("Échecs")}
          value={share(d?.failed, q)}
          hint={`${fmtInt.format(d?.servfail ?? 0)} SERVFAIL`}
          tone={failPct >= 5 ? "alert" : failPct >= 1 ? "warning" : undefined}
          delta={deltaPts(d?.failed, q, p?.failed, pq, "down")}
          loading={loading}
        />
        <Kpi
          icon={Gauge}
          title={t("Temps de réponse")}
          value={ms(d?.latencyP50Ms)}
          hint={d?.latencyP95Ms ? t("médiane · 95 % sous {v}", { v: ms(d.latencyP95Ms) }) : t("médiane")}
          delta={d?.latencyP50Ms ? deltaPct(d.latencyP50Ms, p?.latencyP50Ms || undefined, "down") : null}
          loading={loading}
        />
      </div>

      <Card className="gap-4" data-testid="dns-origin-chart">
        <CardHeader>
          <CardTitle icon={ChartArea}>{t("Requêtes par origine de la réponse")}</CardTitle>
          <CardDescription>
            {bucket >= 86400
              ? t("Une valeur par jour. Survol ou flèches du clavier pour le détail.")
              : t("Une valeur par heure. Survol ou flèches du clavier pour le détail.")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {s && (
            <TimeChart
              points={d?.series ?? []}
              series={origin}
              bucketSeconds={bucket}
              mode={bucket >= 86400 ? "bars" : "area"}
              height={260}
              label={t("Requêtes DNS par origine de la réponse")}
              showTotal
            />
          )}
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="min-w-0 gap-4" data-testid="dns-rcodes">
          <CardHeader>
            <CardTitle icon={ChartPie} className="text-base">{t("Codes de réponse")}</CardTitle>
            <CardDescription>{t("Sur la période")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap items-center gap-6">
            <Donut
              total={fmtCompact.format(q)}
              caption={t("requêtes")}
              parts={(d?.rcodes ?? []).map((r) => ({ label: r.name ?? "", value: r.count ?? 0, color: rcodeColor[r.name ?? ""] ?? 1 }))}
            />
            <ul className="min-w-40 flex-1 space-y-1.5 text-sm">
              {(d?.rcodes ?? []).slice(0, 6).map((r) => (
                <li key={r.name} className="flex items-center gap-2">
                  <span className={cn("size-2.5 shrink-0 rounded-[3px]", colorClass[rcodeColor[r.name ?? ""] ?? 1].bg)} aria-hidden />
                  <span className="flex-1 font-mono text-xs">{r.name}</span>
                  <span className="text-xs tabular-nums">{share(r.count, q)}</span>
                </li>
              ))}
              {(d?.rcodes?.length ?? 0) === 0 && <li className="text-muted-foreground">{t("Rien sur cette période.")}</li>}
            </ul>
          </CardContent>
        </Card>
        <Card className="min-w-0 gap-4" data-testid="dns-types">
          <CardHeader>
            <CardTitle icon={Shapes} className="text-base">{t("Types de requêtes")}</CardTitle>
            <CardDescription>{t("Sur la période")}</CardDescription>
          </CardHeader>
          <CardContent>
            <ShareBars
              items={d?.types}
              total={q}
              linkOf={(t) => `/logs?tab=dns&period=${logsPeriod}&type=${encodeURIComponent(t.name ?? "")}`}
            />
          </CardContent>
        </Card>
        <Card className="min-w-0 gap-4" data-testid="dns-latency">
          <CardHeader>
            <CardTitle icon={Gauge} className="text-base">{t("Temps de réponse")}</CardTitle>
            <CardDescription>{t("Médiane et 95 % des réponses, toutes origines")}</CardDescription>
          </CardHeader>
          <CardContent>
            {s && (
              <TimeChart
                points={(d?.series ?? []).map((p) => ({
                  t: p.t,
                  p50: p.queries ? p.latencyP50Ms : null,
                  p95: p.queries ? p.latencyP95Ms : null,
                }))}
                series={[
                  { key: "p50", label: t("Médiane"), color: 1 },
                  { key: "p95", label: `95${PCT}`, color: 2 },
                ]}
                bucketSeconds={bucket}
                mode="lines"
                height={170}
                format={(v) => ms(v)}
                axisFormat={(v) => `${v.toLocaleString(LOCALE, { maximumFractionDigits: 2 })} ms`}
                decimals
                label={t("Temps de réponse DNS")}
              />
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card className="min-w-0 gap-4" data-testid="dns-types-chart">
          <CardHeader>
            <CardTitle icon={ChartLine} className="text-base">{t("Requêtes par type")}</CardTitle>
            <CardDescription>
              {bucket >= 86400 ? t("Les types les plus fréquents, une valeur par jour.") : t("Les types les plus fréquents, une valeur par heure.")}
            </CardDescription>
          </CardHeader>
          <CardContent>{s && <TypesChart s={s} />}</CardContent>
        </Card>
        <Card className="min-w-0 gap-4" data-testid="dns-forwarders">
          <CardHeader>
            <CardTitle icon={Forward} className="text-base">{t("Redirecteurs")}</CardTitle>
            <CardDescription>{t("Relevé chaque minute : disponibilité et temps de la dernière réponse.")}</CardDescription>
          </CardHeader>
          <CardContent>
            <ForwarderHealth rows={d?.forwarders ?? []} periodLabel={bucket >= 86400 ? t("Par jour") : t("Par heure")} />
          </CardContent>
        </Card>
      </div>

      <div className={cn("grid gap-4", hasBlocked ? "lg:grid-cols-3" : "lg:grid-cols-2")}>
        <TopList
          testId="stats-top-domains"
          icon={Globe}
          title={t("Top domaines")}
          iconOf={(x) => <SiteLogo domain={x.name} className="self-center" />}
          items={d?.topDomains}
          total={q}
          linkOf={(t) => `/logs?tab=dns&period=${logsPeriod}&q=${encodeURIComponent(t.name ?? "")}`}
        />
        <TopList
          testId="stats-top-clients"
          icon={MonitorSmartphone}
          title={t("Top clients")}
          description={t("Avec le nom du bail DHCP actif")}
          items={d?.topClients}
          total={q}
          barClass="bg-series-4"
          iconOf={(t) => <DeviceIcon names={[s?.clientNames?.[t.name ?? ""]]} className="size-3.5 self-center" />}
          sub={(t) => s?.clientNames?.[t.name ?? ""]}
          linkOf={(t) => `/logs?tab=dns&period=${logsPeriod}&client=${encodeURIComponent(t.name ?? "")}`}
        />
        {hasBlocked && (
          <TopList
            testId="stats-top-blocked"
            icon={ShieldBan}
            title={t("Top bloqués")}
            iconOf={(x) => <SiteLogo domain={x.name} className="self-center" />}
            items={d?.topBlocked}
            total={d?.blocked ?? 0}
            barClass="bg-series-2"
            linkOf={(t) => `/logs?tab=dns&period=${logsPeriod}&source=blocked&q=${encodeURIComponent(t.name ?? "")}`}
          />
        )}
      </div>
    </div>
  )
}

/** Queries by type over time: the 4 most frequent types, the rest as "Autres". */
function TypesChart({ s }: { s: Stats }) {
  const names = (s.dns?.typeNames ?? []).filter((n) => n !== "OTHER")
  const shown = names.slice(0, 4)
  const series: ChartSeries[] = shown.map((n, i) => ({ key: n, label: n, color: ([1, 3, 4, 2] as ChartColor[])[i] }))
  const points = (s.dns?.typeSeries ?? []).map((p) => {
    const out: Record<string, unknown> = { t: p.t }
    let other = 0
    for (const [k, v] of Object.entries(p.counts ?? {})) {
      if (shown.includes(k)) out[k] = v
      else other += v
    }
    for (const k of shown) out[k] ??= 0
    out.other = other
    return out
  })
  if (names.length > shown.length || (s.dns?.typeNames ?? []).includes("OTHER")) series.push({ key: "other", label: t("Autres"), color: 5 })
  if (series.length === 0) return <p className="text-sm text-muted-foreground">{t("Rien sur cette période.")}</p>
  return (
    <TimeChart
      points={points}
      series={series}
      bucketSeconds={s.bucketSeconds ?? 3600}
      mode={(s.bucketSeconds ?? 3600) >= 86400 ? "bars" : "area"}
      height={220}
      label={t("Requêtes DNS par type")}
      showTotal
    />
  )
}
