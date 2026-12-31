import type * as React from "react"
import { Link } from "react-router"
import { useQuery } from "@tanstack/react-query"
import {
  ArrowRight,
  CirclePause,
  Forward,
  Gauge,
  GitCompareArrows,
  Globe,
  HeartPulse,
  Link2,
  type LucideIcon,
  MonitorSmartphone,
  Network,
  Radar,
  RefreshCw,
  Server,
  Shapes,
  ShieldBan,
  ShieldCheck,
  Timer,
  TriangleAlert,
  Unlink2,
  Zap,
} from "lucide-react"
import { recentBlockedQuery, recentLeasesQuery, statsQuery } from "@/api/queries"
import type { ClusterRole, Dashboard, DashboardBlocking, DashboardForwarder, DashboardHa, DashboardScope, TopCount } from "@/api/types"
import { SiteLogo } from "@/components/site-logo"
import { ClusterRoleBadge } from "@/components/cluster"
import { DeviceIcon } from "@/components/device-icon"
import { LeaseStateBadge, UsageBar, usageToneClass } from "@/components/dhcp"
import { ForwarderHealth } from "@/components/forwarder-health"
import { IconTile, type IconTone } from "@/components/icon-tile"
import { Donut, colorClass } from "@/components/time-chart"
import { Badge } from "@/components/ui/badge"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { clientPath } from "@/lib/clients"
import { activeLeasesLabel } from "@/lib/dhcp"
import { formatRelativeShort, LOCALE } from "@/lib/format"
import { scopeTone } from "@/lib/health"
import { t } from "@/lib/i18n"
import { compact, fmtInt, formatPct, formatRate, hhmm } from "@/lib/logs"
import { dayTrend, typeParts } from "@/lib/trends"
import { cn } from "@/lib/utils"
import { DeltaBadge, deltaPct, type Delta } from "./stats/common"

/* Blocks of the dashboard. */

const rowLink = "transition-colors hover:bg-muted/60 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"

/** Header of a block: icon and title, with the link to the page that shows more. */
export function MoreHeader({ icon, title, description, to, more, badge }: { icon: LucideIcon; title: string; description?: string; to: string; more: string; badge?: React.ReactNode }) {
  return (
    <CardHeader className="flex flex-row items-start justify-between gap-2">
      <div className="min-w-0 space-y-1.5">
        <CardTitle icon={icon}>
          <span className="min-w-0">{title}</span>
          {badge}
        </CardTitle>
        {description && <CardDescription>{description}</CardDescription>}
      </div>
      <Link to={to} className="inline-flex shrink-0 items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        {more} <ArrowRight className="size-4" />
      </Link>
    </CardHeader>
  )
}

/** Hint of "Requêtes 24 h": failures and NXDOMAIN share. */
function queriesHint(d?: Dashboard): string {
  const dns = d?.dns
  if (!dns) return ""
  const parts: string[] = []
  if (dns.failed24h) parts.push(t("{n} en échec", { n: fmtInt.format(dns.failed24h) }))
  if (dns.queries24h && dns.nxdomain24h) parts.push(`${formatPct((dns.nxdomain24h / dns.queries24h) * 100)} NXDOMAIN`)
  return parts.length ? t("dont {x}", { x: parts.join(" · ") }) : t("dernières 24 heures")
}

/** Milliseconds: "0,3 ms", "4,5 ms", "38 ms" ("—" without data). */
function latency(v?: number): string {
  if (!v || v <= 0) return "—"
  return `${v.toLocaleString(LOCALE, { maximumFractionDigits: v < 1 ? 2 : v < 10 ? 1 : 0 })} ms`
}

function scopesHint(d: Dashboard): string {
  const n = d.dhcp?.scopes?.length ?? 0
  if (n === 0) return t("aucune étendue DHCP")
  // "Almost full" = the scope's own alert threshold is reached.
  const full = (d.dhcp?.scopes ?? []).filter((s) => scopeTone(s) === "alert").length
  if (full > 0) return t(full > 1 ? "{n} étendues presque pleines" : "{n} étendue presque pleine", { n: full })
  return t(n > 1 ? "dans {n} étendues" : "dans {n} étendue", { n })
}

/** Figures at the top, with their change since the day before when it is known. */
export function Kpis({ d, blocking }: { d?: Dashboard; blocking: boolean }) {
  // Two whole days of hours: every 5 minutes is enough for a trend.
  const stats = useQuery({ ...statsQuery("24h", "self"), refetchInterval: 300_000 })
  const trend = dayTrend(stats.data)
  const dns = d?.dns
  return (
    <div className={cn("grid grid-cols-2 gap-3 @2xl:grid-cols-3", blocking ? "@5xl:grid-cols-6" : "@5xl:grid-cols-5")} data-testid="kpis">
      <Kpi icon={Zap} tone="queries" title={t("Requêtes/s")} value={d ? formatRate(dns?.qps ?? 0) : undefined} hint={t("sur la dernière minute")} />
      <Kpi
        icon={Globe}
        tone="queries"
        title={t("Requêtes 24 h")}
        value={d ? fmtInt.format(dns?.queries24h ?? 0) : undefined}
        hint={queriesHint(d)}
        warn={(dns?.failed24h ?? 0) > 0}
        delta={trend && deltaPct(trend.now.queries, trend.before.queries)}
      />
      <Kpi ring={dns?.cacheHitRate ?? 0} title={t("Taux de cache")} value={d ? formatPct(dns?.cacheHitRate) : undefined} hint={t("sur une heure")} />
      <Kpi
        icon={Gauge}
        tone="time"
        title={t("Latence")}
        value={d ? latency(dns?.latencyP50Ms) : undefined}
        hint={dns?.latencyP95Ms ? t("médiane 24 h · 95 % sous {v}", { v: latency(dns.latencyP95Ms) }) : t("médiane sur 24 h")}
        to="/stats"
        delta={trend && deltaPct(trend.now.latencyP50Ms || undefined, trend.before.latencyP50Ms, "down")}
      />
      {blocking && (
        <Kpi
          icon={ShieldBan}
          tone="blocked"
          title={t("Bloquées 24 h")}
          value={fmtInt.format(dns?.blocked24h ?? 0)}
          hint={t("publicités et traqueurs")}
          to="/blocking"
          delta={trend && deltaPct(trend.now.blocked, trend.before.blocked)}
        />
      )}
      <Kpi icon={Timer} tone="ok" title={t("Baux actifs")} value={d ? fmtInt.format(d.dhcp?.activeLeases ?? 0) : undefined} hint={d ? scopesHint(d) : ""} to="/dhcp/leases" />
    </div>
  )
}

/** Share drawn as a ring, in place of the icon. */
function Ring({ percent }: { percent: number }) {
  const p = Math.max(0, Math.min(100, percent))
  return (
    <svg viewBox="0 0 32 32" className="size-8 shrink-0 -rotate-90" aria-hidden>
      <circle cx={16} cy={16} r={13} fill="none" strokeWidth={5} className="stroke-series-3/20" />
      <circle cx={16} cy={16} r={13} fill="none" strokeWidth={5} pathLength={100} strokeDasharray={`${p} 100`} className="stroke-series-3 transition-[stroke-dasharray]" />
    </svg>
  )
}

type KpiProps = { title: string; value?: string; hint: string; to?: string; warn?: boolean; delta?: Delta | null } & ({ icon: LucideIcon; tone: IconTone; ring?: undefined } | { ring: number })

function Kpi({ title, value, hint, to, warn, delta, ...mark }: KpiProps) {
  const body = (
    <>
      <div className="flex items-center gap-2.5">
        {mark.ring !== undefined ? <Ring percent={mark.ring} /> : <IconTile icon={mark.icon} tone={mark.tone} />}
        <span className="min-w-0 truncate text-sm text-muted-foreground" title={title}>
          {title}
        </span>
      </div>
      {value === undefined ? (
        <Skeleton className="mt-2.5 h-8 w-20" />
      ) : (
        <div className="mt-2.5 flex flex-wrap items-baseline gap-x-2">
          <span className="text-[1.75rem] leading-9 font-bold tracking-tight tabular-nums" data-testid={`kpi-${title}`}>
            {value}
          </span>
          {delta && <DeltaBadge d={delta} period={t("aux 24 h d'avant")} />}
        </div>
      )}
      <p className={cn("mt-1 text-xs text-pretty", warn ? "text-warning" : "text-muted-foreground")}>{hint || " "}</p>
    </>
  )
  const box = "block min-w-0 rounded-xl border bg-card p-4"
  return to ? (
    <Link to={to} className={cn(box, "transition-colors hover:border-brand/50 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none")}>
      {body}
    </Link>
  ) : (
    <div className={box}>{body}</div>
  )
}

export function Tops({ d, blocking }: { d?: Dashboard; blocking: boolean }) {
  return (
    <div className={cn("grid gap-4", blocking ? "lg:grid-cols-3" : "lg:grid-cols-2")}>
      <TopCard
        testId="top-domains"
        icon={Globe}
        title={t("Top domaines (24 h)")}
        items={d?.dns?.topDomains}
        iconOf={(x) => <SiteLogo domain={x.name} className="self-center" />}
        mono
        linkOf={(t) => `/logs?tab=dns&period=24h&q=${encodeURIComponent(t.name ?? "")}`}
        linkLabel={(x) => t("Voir les requêtes pour {n}", { n: x.name ?? "" })}
        loading={!d}
      />
      <TopCard
        testId="top-clients"
        icon={MonitorSmartphone}
        title={t("Top clients (24 h)")}
        items={d?.dns?.topClients}
        iconOf={(t) => <DeviceIcon names={[d?.clientNames?.[t.name ?? ""]]} className="size-3.5 self-center" />}
        sub={(t) => d?.clientNames?.[t.name ?? ""]}
        mono
        linkOf={(t) => clientPath({ ip: t.name })}
        linkLabel={(x) => t("Fiche du client {n}", { n: x.name ?? "" })}
        loading={!d}
      />
      {blocking && (
        <TopCard
          testId="top-blocked"
          icon={ShieldBan}
          title={t("Top bloqués (24 h)")}
          items={d?.dns?.topBlocked}
          iconOf={(x) => <SiteLogo domain={x.name} className="self-center" />}
          mono
          barClass="bg-series-2"
          linkOf={(t) => `/logs?tab=dns&period=24h&source=blocked&q=${encodeURIComponent(t.name ?? "")}`}
          linkLabel={(x) => t("Voir les requêtes bloquées pour {n}", { n: x.name ?? "" })}
          loading={!d}
        />
      )}
    </div>
  )
}

/** Ranked list with an inline bar proportional to the count (the first one is the longest). */
function TopCard({
  title,
  items,
  linkOf,
  linkLabel,
  mono,
  barClass = "bg-series-1",
  loading,
  testId,
  sub,
  icon,
  iconOf,
}: {
  title: string
  icon: LucideIcon
  items?: TopCount[]
  /** Icon before the name (kind of device, logo of the site). */
  iconOf?: (t: TopCount) => React.ReactNode
  /** Text after the name (e.g. the DHCP host name of a client). */
  sub?: (t: TopCount) => string | undefined
  linkOf: (t: TopCount) => string
  linkLabel: (t: TopCount) => string
  mono?: boolean
  barClass?: string
  loading?: boolean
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
      </CardHeader>
      <CardContent>
        {loading ? (
          <div className="space-y-2">
            {Array.from({ length: 5 }).map((_, i) => (
              <Skeleton key={i} className="h-5 w-full" />
            ))}
          </div>
        ) : list.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("Rien pour l'instant.")}</p>
        ) : (
          <ol className="-mx-2 space-y-0.5">
            {list.map((x, i) => (
              <li key={x.name ?? i}>
                <Link
                  to={linkOf(x)}
                  aria-label={
                    (x.count ?? 0) > 1
                      ? t("{l} ({n} requêtes)", { l: linkLabel(x), n: fmtInt.format(x.count ?? 0) })
                      : t("{l} ({n} requête)", { l: linkLabel(x), n: fmtInt.format(x.count ?? 0) })
                  }
                  className="group flex items-center gap-2 rounded-md px-2 py-1 text-sm transition-colors hover:bg-muted/60 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
                >
                  <span className="w-4 shrink-0 text-right text-xs text-muted-foreground tabular-nums">{i + 1}</span>
                  <span className="min-w-0 flex-1">
                    <span className="flex min-w-0 items-baseline gap-2">
                      {iconOf?.(x)}
                      <span className={cn("truncate", sub?.(x) && "max-w-[70%] shrink-0", mono && "font-mono text-xs")} title={x.name}>
                        {x.name}
                      </span>
                      {sub?.(x) && <span className="truncate text-xs text-muted-foreground">{sub(x)}</span>}
                    </span>
                    <span className="mt-0.5 block h-1 w-full rounded-full bg-muted" aria-hidden>
                      <span className={cn("block h-1 rounded-full", barClass)} style={{ width: `${((x.count ?? 0) / max) * 100}%` }} />
                    </span>
                  </span>
                  <span className="w-14 shrink-0 text-right text-xs text-muted-foreground tabular-nums">{fmtInt.format(x.count ?? 0)}</span>
                </Link>
              </li>
            ))}
          </ol>
        )}
      </CardContent>
    </Card>
  )
}

const SCOPES = 6

/** Fullest scopes first: the card stays next to the chart, the others are one click away. */
export function ScopesCard({ scopes, loading }: { scopes?: DashboardScope[]; loading: boolean }) {
  const sorted = [...(scopes ?? [])].sort((a, b) => Number(scopeTone(b) === "alert") - Number(scopeTone(a) === "alert") || (b.percent ?? 0) - (a.percent ?? 0))
  const more = sorted.length - SCOPES
  return (
    <Card className="gap-4" data-testid="scopes-card">
      <MoreHeader icon={Network} title={t("Étendues DHCP")} to="/dhcp/scopes" more={t("Tout voir")} />
      <CardContent className="@container">
        {loading ? (
          <Skeleton className="h-16 w-full" />
        ) : sorted.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("Aucune étendue DHCP pour l'instant.")}</p>
        ) : (
          <>
            <ul className="-mx-2 grid gap-x-6 gap-y-1 @3xl:grid-cols-2">
              {sorted.slice(0, SCOPES).map((s) => {
                const tone = scopeTone(s)
                return (
                  <li key={s.id}>
                    <Link to={`/dhcp/scopes/${encodeURIComponent(s.id ?? "")}/map`} className={cn("block space-y-1.5 rounded-md px-2 py-2", rowLink)} data-testid={`scope-${s.id}`}>
                      <div className="flex items-center gap-2 text-sm">
                        {tone === "alert" && (
                          <TriangleAlert className="size-3.5 shrink-0 text-destructive" aria-label={t("Seuil d'alerte atteint ({n} %)", { n: s.alertThreshold || 80 })} />
                        )}
                        <span className="min-w-0 truncate font-medium">{s.name}</span>
                        {s.vlanId != null && (
                          <Badge variant="outline" className="shrink-0">
                            VLAN {s.vlanId}
                          </Badge>
                        )}
                        <span className={cn("ml-auto shrink-0 font-medium tabular-nums", tone !== "ok" && usageToneClass[tone].text)}>{formatPct(s.percent)}</span>
                      </div>
                      <UsageBar percent={s.percent} alert={s.alert} threshold={s.alertThreshold || 80} label={t("Remplissage de {n}", { n: s.name ?? "" })} />
                      <div className="flex justify-between gap-2 text-xs text-muted-foreground">
                        <span className="truncate font-mono">{s.network}</span>
                        <span className="shrink-0 tabular-nums">
                          {fmtInt.format(s.used ?? 0)} / {fmtInt.format(s.size ?? 0)}
                        </span>
                      </div>
                    </Link>
                  </li>
                )
              })}
            </ul>
            <p className="mt-2 text-xs text-muted-foreground">
              {more > 0
                ? t(more > 1 ? "{n} autres étendues, moins remplies." : "{n} autre étendue, moins remplie.", { n: more })
                : t("Le repère sur la barre est le seuil d'alerte.")}
            </p>
          </>
        )}
      </CardContent>
    </Card>
  )
}

/** Query types over 24 h: ring of the main ones, and each one with a link to the logs filtered on it. */
export function TypesCard({ items, total, loading }: { items?: TopCount[]; total: number; loading: boolean }) {
  const parts = typeParts(items).slice(0, 7)
  const own = parts.filter((p) => p.color !== 6)
  // Everything else is one grey part, the types out of the list included.
  const rest = Math.max(0, total - own.reduce((a, p) => a + p.count, 0))
  return (
    <Card className="gap-4" data-testid="types-card">
      <CardHeader>
        <CardTitle icon={Shapes}>{t("Types de requêtes (24 h)")}</CardTitle>
      </CardHeader>
      <CardContent className={cn("@container", parts.length > 0 && "flex-1 content-center")}>
        {loading ? (
          <Skeleton className="h-36 w-full" />
        ) : parts.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("Rien pour l'instant.")}</p>
        ) : (
          <div className="flex flex-col items-center gap-x-6 gap-y-3 @xs:flex-row">
            <Donut
              total={compact(total)}
              caption={t("requêtes")}
              parts={[...own.map((p) => ({ label: p.name, value: p.count, color: p.color })), ...(rest > 0 ? [{ label: t("Autres"), value: rest, color: 6 as const }] : [])]}
            />
            <ul className="w-full min-w-0 flex-1 space-y-0.5">
              {parts.map((x) => (
                <li key={x.name}>
                  <Link
                    to={`/logs?tab=dns&period=24h&type=${encodeURIComponent(x.name)}`}
                    aria-label={t("Voir les requêtes {n} ({c})", { n: x.name, c: fmtInt.format(x.count) })}
                    title={fmtInt.format(x.count)}
                    className={cn("flex items-center gap-2 rounded-md px-2 py-1 text-xs", rowLink)}
                  >
                    <span className={cn("size-2.5 shrink-0 rounded-[3px]", colorClass[x.color].bg)} aria-hidden />
                    <span className="min-w-0 flex-1 truncate font-mono">{x.name}</span>
                    <span className="tabular-nums">{total ? formatPct((x.count / total) * 100) : "—"}</span>
                  </Link>
                </li>
              ))}
            </ul>
          </div>
        )}
      </CardContent>
    </Card>
  )
}

const RECENT = 6

/** Last addresses given or renewed. */
export function LeasesCard() {
  const q = useQuery(recentLeasesQuery(RECENT))
  const list = q.data?.items ?? []
  return (
    <Card className="gap-3" data-testid="recent-leases">
      <MoreHeader icon={Timer} title={t("Derniers baux")} to="/dhcp/leases" more={t("Tout voir")} />
      <CardContent className="@container">
        {q.isPending ? (
          <Skeleton className="h-40 w-full" />
        ) : !q.data ? (
          <p className="text-sm text-muted-foreground">{t("Liste indisponible pour l'instant.")}</p>
        ) : list.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("Aucun bail actif.")}</p>
        ) : (
          <table className="w-full table-fixed text-sm">
            <thead className="text-left text-xs text-muted-foreground">
              <tr className="border-b [&>th]:px-2 [&>th]:py-2 [&>th]:font-medium">
                <th>{t("Appareil")}</th>
                <th className="w-32">{t("Adresse")}</th>
                <th className="hidden w-40 @4xl:table-cell">MAC</th>
                <th className="hidden w-32 @lg:table-cell">{t("Étendue")}</th>
                <th className="hidden w-24 @xl:table-cell">{t("État")}</th>
                <th className="hidden w-28 text-right @md:table-cell">{t("Expire")}</th>
              </tr>
            </thead>
            <tbody>
              {list.map((l) => {
                const name = l.deviceName || l.hostname
                return (
                  <tr key={`${l.scopeId}|${l.ip}`} className="border-b last:border-0 [&>td]:px-2 [&>td]:py-2">
                    <td>
                      <Link to={clientPath({ mac: l.mac, ip: l.ip })} className="flex min-w-0 items-center gap-2 hover:underline" title={name || undefined}>
                        <DeviceIcon names={[l.deviceName, l.hostname]} className="text-brand" />
                        <span className={cn("truncate", !name && "text-muted-foreground")}>{name || t("sans nom")}</span>
                      </Link>
                    </td>
                    <td className="font-mono text-xs">{l.ip}</td>
                    <td className="hidden font-mono text-xs text-muted-foreground @4xl:table-cell">{l.mac || "—"}</td>
                    <td className="hidden truncate @lg:table-cell" title={l.scopeName}>
                      {l.scopeName}
                    </td>
                    <td className="hidden @xl:table-cell">
                      <LeaseStateBadge state={l.state} />
                    </td>
                    <td className="hidden text-right text-xs text-muted-foreground tabular-nums @md:table-cell">{formatRelativeShort(l.ends)}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </CardContent>
    </Card>
  )
}

const relTime = new Intl.RelativeTimeFormat(LOCALE, { numeric: "auto" })
function sinceLabel(t: string): string {
  const s = Math.max(0, Math.round((Date.now() - new Date(t).getTime()) / 1000))
  if (s < 60) return relTime.format(-s, "second")
  if (s < 3600) return relTime.format(-Math.round(s / 60), "minute")
  if (s < 86400) return relTime.format(-Math.round(s / 3600), "hour")
  return relTime.format(-Math.round(s / 86400), "day")
}

type HaNode = NonNullable<DashboardHa["nodes"]>[number]

function NodeTile({ n }: { n: HaNode }) {
  return (
    <div className={cn("flex min-w-0 flex-1 flex-col items-center gap-1 rounded-lg border bg-muted/30 px-2 py-3 text-center", n.online ? "border-success/40" : "border-destructive/50")}>
      <IconTile icon={Server} tone={n.online ? "ok" : "error"} className="size-9" />
      <span className="mt-1 w-full truncate text-sm font-medium" title={n.name}>
        {n.name}
      </span>
      {n.online ? <ClusterRoleBadge role={(n.role as ClusterRole) || undefined} /> : <Badge variant="destructive">{t("hors ligne")}</Badge>}
      <span className="text-xs text-muted-foreground tabular-nums">{activeLeasesLabel(n.leases ?? 0)}</span>
    </div>
  )
}

function StateRow({ icon: Icon, tone, children }: { icon: LucideIcon; tone: "ok" | "warning" | "error" | "off"; children: React.ReactNode }) {
  const color = { ok: "text-success", warning: "text-warning", error: "text-destructive", off: "text-muted-foreground" }[tone]
  return (
    <li className="flex items-center gap-2">
      <Icon className={cn("size-4 shrink-0", color)} aria-hidden />
      <span className={cn((tone === "warning" || tone === "error") && color)}>{children}</span>
    </li>
  )
}

export function HaCard({ ha }: { ha: DashboardHa }) {
  const gaps = ha.gaps ?? 0
  const nodes = ha.nodes ?? []
  const unknown = ha.unknownLeases ?? 0
  const LinkIcon = ha.peerOnline ? Link2 : Unlink2
  return (
    <Card className="gap-4" data-testid="ha-card">
      <MoreHeader icon={HeartPulse} title={t("Haute disponibilité")} to="/cluster" more="Cluster" />
      <CardContent className="@container">
        <div className="grid items-center gap-x-8 gap-y-4 @2xl:grid-cols-2">
          <div className="flex items-center" data-testid="ha-split">
            {nodes.flatMap((n, i) => [
              i > 0 && (
                <span key={`link-${i}`} className={cn("flex w-10 shrink-0 items-center", ha.peerOnline ? "text-success" : "text-destructive")} aria-hidden>
                  <span className={cn("h-0 flex-1 border-t-2 border-current", !ha.peerOnline && "border-dashed")} />
                  <LinkIcon className="mx-0.5 size-4" />
                  <span className={cn("h-0 flex-1 border-t-2 border-current", !ha.peerOnline && "border-dashed")} />
                </span>
              ),
              <NodeTile key={n.name ?? i} n={n} />,
            ])}
          </div>
          <ul className="space-y-1.5 text-sm">
            <StateRow icon={LinkIcon} tone={ha.peerOnline ? "ok" : "error"}>
              {ha.peerOnline ? t("Autre nœud en ligne") : t("Autre nœud hors ligne")}
            </StateRow>
            {ha.witnessMode !== "none" &&
              (ha.witnessChecked || ha.role === "primary" ? (
                <StateRow icon={Radar} tone={ha.witnessReachable ? "ok" : "error"}>
                  {ha.witnessReachable ? t("Témoin joignable") : t("Témoin injoignable")}
                </StateRow>
              ) : (
                // A secondary does not contact a witness container: nothing to report here.
                <StateRow icon={Radar} tone="off">
                  {t("Témoin suivi par le primaire")}
                </StateRow>
              ))}
            <StateRow icon={GitCompareArrows} tone={gaps > 0 ? "warning" : "ok"}>
              {gaps === 0 ? t("Aucun écart") : t(gaps > 1 ? "{n} écarts" : "{n} écart", { n: gaps })}
            </StateRow>
            {ha.lastSync && (
              <StateRow icon={RefreshCw} tone="off">
                {t("Dernière synchro {t}", { t: sinceLabel(ha.lastSync) })}
              </StateRow>
            )}
            {unknown > 0 && (
              <StateRow icon={Timer} tone="off">
                {t("{n} donnés par une version précédente", { n: activeLeasesLabel(unknown) })}
              </StateRow>
            )}
          </ul>
        </div>
      </CardContent>
    </Card>
  )
}

export function ForwardersCard({ list }: { list: DashboardForwarder[] }) {
  return (
    <Card className="min-w-0 gap-3" data-testid="forwarders-card">
      <MoreHeader icon={Forward} title={t("Redirecteurs")} description={t("État maintenant ; disponibilité et temps de réponse sur 24 h.")} to="/dns/forwarders" more={t("Tout voir")} />
      <CardContent>
        <ForwarderHealth
          live
          periodLabel="24 h"
          rows={list.map((f) => ({ ...f, upPct: f.upPct24h, avgMs: f.avgMs24h }))}
        />
      </CardContent>
    </Card>
  )
}

/** Share of blocked queries, and the last ones. */
export function BlockingCard({ b }: { b: DashboardBlocking }) {
  const q = useQuery(recentBlockedQuery(RECENT))
  const list = q.data?.items ?? []
  return (
    <Card className="gap-4" data-testid="blocking-card">
      <MoreHeader
        icon={ShieldBan}
        title={t("Blocage")}
        to="/logs?tab=dns&period=24h&source=blocked"
        more={t("Tout voir")}
        badge={
          b.paused ? (
            <Badge variant="outline" className="border-warning/50 text-warning">
              <CirclePause /> {t("en pause")}
            </Badge>
          ) : (
            <Badge variant="outline" className="border-success/40 text-success">
              <ShieldCheck /> {t("actif")}
            </Badge>
          )
        }
      />
      <CardContent className="@container">
        <div className="grid gap-x-8 gap-y-4 @2xl:grid-cols-[14rem_minmax(0,1fr)]">
          <Link to="/blocking" className={cn("-m-2 block self-start rounded-md p-2", rowLink)}>
            <div className="text-3xl font-bold tracking-tight">{formatPct(b.percent)}</div>
            <p className="mt-1 text-xs text-muted-foreground">
              {t("Requêtes bloquées : {b} sur {q}", { b: fmtInt.format(b.blocked ?? 0), q: fmtInt.format(b.queries ?? 0) })}
            </p>
          </Link>
          {q.isPending ? (
            <Skeleton className="h-32 w-full" />
          ) : list.length === 0 ? (
            <p className="text-sm text-muted-foreground">{q.data ? t("Aucune requête bloquée dans le journal.") : t("Liste indisponible pour l'instant.")}</p>
          ) : (
            <ul className="-mx-2 grid gap-x-6 @4xl:grid-cols-2" aria-label={t("Dernières requêtes bloquées")} data-testid="recent-blocked">
              {list.map((e) => (
                <li key={e.id}>
                  <Link to={`/logs?tab=dns&period=24h&source=blocked&q=${encodeURIComponent(e.name ?? "")}`} className={cn("flex items-center gap-2.5 rounded-md px-2 py-1.5 text-xs", rowLink)}>
                    <SiteLogo domain={e.name} />
                    <span className="shrink-0 text-muted-foreground tabular-nums">{e.time ? hhmm.format(new Date(e.time)) : ""}</span>
                    <span className="min-w-0 flex-1 truncate font-mono" title={e.name}>
                      {e.name}
                    </span>
                    <span className="max-w-[35%] shrink-0 truncate text-muted-foreground" title={e.client}>
                      {e.clientName || e.client}
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </div>
      </CardContent>
    </Card>
  )
}
