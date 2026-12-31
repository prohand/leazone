import type * as React from "react"
import { Link } from "react-router"
import { useQuery } from "@tanstack/react-query"
import {
  ArrowRight,
  Circle,
  CircleCheck,
  CirclePause,
  HeartPulse,
  ShieldBan,
  TriangleAlert,
  X,
} from "lucide-react"
import { meQuery } from "@/api/queries"
import type { Dashboard, DashboardBlocking, DashboardForwarder, DashboardHa, DashboardScope, DnsListener, TopCount } from "@/api/types"
import { ClusterRoleBadge } from "@/components/cluster"
import { UsageBar, usageToneClass } from "@/components/dhcp"
import { ForwarderHealth } from "@/components/forwarder-health"
import { PageHeader } from "@/components/page-header"
import { QueryChart } from "@/components/query-chart"
import { StatusDot, type DotTone } from "@/components/status-dot"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { useDismissed } from "@/hooks/use-dismissed"
import { useDashboard } from "@/hooks/use-dashboard"
import { useCurrentUser } from "@/hooks/use-session"
import { humanDuration } from "@/lib/dns"
import { healthItems, healthSummary, scopeTone } from "@/lib/health"
import { fmtInt, formatRate, formatPct, hhmm } from "@/lib/logs"
import { can } from "@/lib/permissions"
import { clientPath } from "@/lib/clients"
import { useDashboardLayout, type BlockId } from "@/lib/dashboard-layout"
import { CustomizeDashboard } from "./dashboard-customize"
import { cn } from "@/lib/utils"
import type { ClusterRole } from "@/api/types"
import { LOCALE } from "@/lib/format"
import { t } from "@/lib/i18n"
import { serverText } from "@/lib/server-text"

/* Dashboard of this node: live figures from the /events stream (polling as a fallback). */

export default function DashboardPage() {
  const dash = useDashboard()
  const d = dash.data
  const blocking = d?.blocking ?? null
  // Polling failed while the stream is down: the figures shown are those of the last answer.
  const stale = dash.isError && !dash.live && !!d
  const side = !!d?.ha || !!blocking
  const [layout, setLayout] = useDashboardLayout()

  const blocks: Record<BlockId, React.ReactNode> = {
    kpis: (
      <>
        <div className={cn("ruled-grid grid-cols-2", blocking ? "lg:grid-cols-3 xl:grid-cols-6" : "lg:grid-cols-5")} data-testid="kpis">
          <Kpi title={t("Requêtes/s")} value={d ? formatRate(d.dns?.qps ?? 0) : undefined} hint={t("sur la dernière minute")} />
          <Kpi
            title={t("Requêtes 24 h")}
            value={d ? fmtInt.format(d.dns?.queries24h ?? 0) : undefined}
            hint={queriesHint(d)}
            tone={(d?.dns?.failed24h ?? 0) > 0 ? "warning" : undefined}
          />
          <Kpi
            title={t("Taux de cache")}
            value={d ? formatPct(d.dns?.cacheHitRate) : undefined}
            hint={t("sur une heure")}
          />
          <Kpi
            title={t("Latence")}
            value={d ? latency(d.dns?.latencyP50Ms) : undefined}
            hint={d?.dns?.latencyP95Ms ? t("médiane 24 h · 95 % sous {v}", { v: latency(d.dns.latencyP95Ms) }) : t("médiane sur 24 h")}
            to="/stats"
          />
          {blocking && (
            <Kpi title={t("Bloquées 24 h")} value={fmtInt.format(d?.dns?.blocked24h ?? 0)} hint={t("publicités et traqueurs")} to="/blocking" />
          )}
          <Kpi
            title={t("Baux actifs")}
            value={d ? fmtInt.format(d.dhcp?.activeLeases ?? 0) : undefined}
            hint={d ? scopesHint(d) : ""}
            to="/dhcp/leases"
          />
        </div>
      </>
    ),
    chart: (
      <>
        <Card className="gap-4" data-testid="queries-chart">
          <CardHeader className="flex flex-row items-start justify-between gap-2">
            <div className="space-y-1.5">
              <CardTitle>{t("Requêtes DNS (dernière heure)")}</CardTitle>
              <CardDescription>{t("Une valeur par minute.")}</CardDescription>
            </div>
            <Link to="/stats" className="inline-flex shrink-0 items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
              {t("Statistiques détaillées")} <ArrowRight className="size-4" />
            </Link>
          </CardHeader>
          <CardContent>
            {d ? (
              <div className={cn("transition-opacity", dash.isFetching && !dash.live && "opacity-90")}>
                <QueryChart points={d.dns?.series ?? []} showBlocked={!!blocking} />
              </div>
            ) : (
              <Skeleton className="h-[240px] w-full" />
            )}
          </CardContent>
        </Card>
      </>
    ),
    tops: (
      <>
        <div className={cn("grid gap-4", blocking ? "lg:grid-cols-3" : "lg:grid-cols-2")}>
          <TopCard
            testId="top-domains"
            title={t("Top domaines (24 h)")}
            items={d?.dns?.topDomains}
            mono
            linkOf={(t) => `/logs?tab=dns&period=24h&q=${encodeURIComponent(t.name ?? "")}`}
            linkLabel={(x) => t("Voir les requêtes pour {n}", { n: x.name ?? "" })}
            loading={!d}
          />
          <TopCard
            testId="top-clients"
            title={t("Top clients (24 h)")}
            items={d?.dns?.topClients}
            sub={(t) => d?.clientNames?.[t.name ?? ""]}
            mono
            linkOf={(t) => clientPath({ ip: t.name })}
            linkLabel={(x) => t("Fiche du client {n}", { n: x.name ?? "" })}
            loading={!d}
          />
          {blocking && (
            <TopCard
              testId="top-blocked"
              title={t("Top bloqués (24 h)")}
              items={d?.dns?.topBlocked}
              mono
              barClass="bg-series-2"
              linkOf={(t) => `/logs?tab=dns&period=24h&source=blocked&q=${encodeURIComponent(t.name ?? "")}`}
              linkLabel={(x) => t("Voir les requêtes bloquées pour {n}", { n: x.name ?? "" })}
              loading={!d}
            />
          )}
        </div>
      </>
    ),
    types: (
      <>
        <div className={cn("grid gap-4", (d?.forwarders?.length ?? 0) > 0 && "lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]")}>
          <TypesCard items={d?.dns?.types24h} total={d?.dns?.queries24h ?? 0} loading={!d} />
          {(d?.forwarders?.length ?? 0) > 0 && <ForwardersCard list={d?.forwarders ?? []} />}
        </div>
      </>
    ),
    dhcp: (
      <>
        {/* The scopes take the whole width when there is nothing beside them (no HA, no blocking). */}
        <div className={cn("grid gap-4", side && "lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]")}>
          <ScopesCard scopes={d?.dhcp?.scopes} loading={!d} />
          {side && (
            <div className="grid content-start gap-4">
              {d?.ha && <HaCard ha={d.ha} />}
              {blocking && <BlockingCard b={blocking} />}
            </div>
          )}
        </div>
      </>
    ),
  }

  return (
    <>
      <PageHeader
        title={t("Tableau de bord")}
        description={
          d ? (
            <span data-testid="node-note">
              {t("Statistiques de ce nœud ({n}), depuis {d}", { n: d.node || "?", d: humanDuration(d.uptimeSeconds ?? 0) || t("quelques secondes") })}
            </span>
          ) : (
            t("État général du serveur DNS et DHCP.")
          )
        }
        actions={
          <>
            <LiveIndicator live={dash.live} hasData={!!d} error={dash.isError && !dash.live} />
            <CustomizeDashboard layout={layout} onChange={setLayout} />
          </>
        }
      />
      {stale && (
        <Alert className="mb-4 border-warning/50" data-testid="dashboard-stale">
          <TriangleAlert className="text-warning" />
          <AlertTitle>{t("Données périmées : serveur injoignable")}</AlertTitle>
          <AlertDescription>
            {t("Les chiffres ci-dessous datent de {t}. Nouvel essai automatique toutes les 5 s.", {
              t: dash.dataUpdatedAt ? hhmm.format(new Date(dash.dataUpdatedAt)) : t("la dernière réponse"),
            })}
          </AlertDescription>
        </Alert>
      )}
      <ListenerAlert listeners={d?.setup?.dnsListeners} />
      <HealthLine d={d} stale={stale} />
      <GettingStarted dashboard={d} />
      <div className="space-y-6">
        {layout.order
          .filter((id) => !layout.hidden.includes(id))
          .map((id) => (
            <section key={id} data-block={id}>
              {blocks[id]}
            </section>
          ))}
      </div>
      {layout.hidden.length === layout.order.length && (
        <p className="text-sm text-muted-foreground">{t("Tous les blocs sont cachés : utilisez « Personnaliser » pour en afficher.")}</p>
      )}
    </>
  )
}

/** t("Requêtes 24 h") hint: failures and NXDOMAIN share. */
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

function LiveIndicator({ live, hasData, error }: { live: boolean; hasData: boolean; error: boolean }) {
  return (
    <span className="inline-flex items-center gap-2 text-xs text-muted-foreground" data-testid="live-indicator" data-live={live}>
      <span className="relative flex size-2">
        {live && <span className="absolute inline-flex size-full animate-ping rounded-full bg-success opacity-60 motion-reduce:hidden" />}
        <span className={cn("relative inline-flex size-2 rounded-full", live ? "bg-success" : error ? "bg-destructive" : "bg-muted-foreground/40")} />
      </span>
      {live ? t("en direct") : error ? (hasData ? t("serveur injoignable") : t("indisponible")) : hasData ? t("mise à jour toutes les 5 s") : t("connexion…")}
    </span>
  )
}

const healthClass: Record<DotTone, string> = {
  ok: "bg-success/15 text-success",
  warning: "bg-warning/15 text-warning",
  error: "bg-destructive/15 text-destructive",
  off: "bg-muted text-muted-foreground",
}

/** One line at the top that says whether everything works and, if not, where to look. */
function HealthLine({ d, stale }: { d?: Dashboard; stale: boolean }) {
  const user = useCurrentUser()
  if (!d) return <Skeleton className="mb-6 h-20 w-full rounded-xl" />
  const items = healthItems(d)
  // Server unreachable: the last answer says nothing of now, so nothing is green.
  const sum = stale ? ({ tone: "off", title: t("Dernier état connu"), text: t("serveur injoignable") } as const) : healthSummary(items)
  const Icon = sum.tone === "ok" ? CircleCheck : TriangleAlert
  return (
    <Card className="mb-6 gap-0 overflow-hidden py-0 xl:flex-row xl:items-stretch" data-testid="health" data-tone={sum.tone}>
      <div className="flex shrink-0 items-center gap-3 px-5 py-4 xl:pr-8" role="status">
        <span className={cn("flex size-9 shrink-0 items-center justify-center rounded-full", healthClass[sum.tone])}>
          <Icon className="size-5" aria-hidden />
        </span>
        <div>
          <div className="text-sm font-semibold">{sum.title}</div>
          <div className="text-xs text-muted-foreground">{sum.text}</div>
        </div>
      </div>
      <ul className="ruled-grid flex-1 grid-cols-2 rounded-none border-0 border-t lg:auto-cols-fr lg:grid-flow-col lg:grid-cols-none xl:border-t-0 xl:border-l">
        {items.map((i) => {
          const body = (
            <>
              <StatusDot tone={stale ? "off" : i.tone} />
              <span className="min-w-0">
                <span className="block truncate font-medium">{i.label}</span>
                <span className="block text-xs text-pretty text-muted-foreground">
                  {i.value}
                </span>
              </span>
            </>
          )
          // Only a point that needs a look has a colour of its own.
          const box = cn("flex h-full min-w-0 items-center gap-2.5 px-4 py-3 text-sm", !stale && i.tone === "error" && "bg-destructive/10", !stale && i.tone === "warning" && "bg-warning/10")
          return (
            <li key={i.id} className="min-w-0" data-testid={`health-${i.id}`} data-tone={i.tone}>
              {i.adminOnly && !can(user?.role, "admin") ? (
                <div className={box}>{body}</div>
              ) : (
                <Link to={i.to} className={cn(box, "transition-colors hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none focus-visible:ring-inset")}>
                  {body}
                </Link>
              )}
            </li>
          )
        })}
      </ul>
    </Card>
  )
}

/** One figure of the strip at the top of the dashboard. */
function Kpi({ title, value, hint, to, tone }: { title: string; value?: string; hint: string; to?: string; tone?: "warning" }) {
  const body = (
    <>
      <div className="truncate text-sm text-muted-foreground" title={title}>
        {title}
      </div>
      {value === undefined ? (
        <Skeleton className="mt-1.5 h-8 w-20" />
      ) : (
        <div className="mt-1 text-[1.75rem] leading-9 font-bold tracking-tight tabular-nums" data-testid={`kpi-${title}`}>
          {value}
        </div>
      )}
      <p className={cn("mt-1 text-xs text-pretty", tone === "warning" ? "text-warning" : "text-muted-foreground")}>{hint || " "}</p>
    </>
  )
  const cell = "min-w-0 px-4 py-4 sm:px-5"
  return to ? (
    <Link to={to} className={cn(cell, "transition-colors hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none focus-visible:ring-inset")}>
      {body}
    </Link>
  ) : (
    <div className={cell}>{body}</div>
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
}: {
  title: string
  items?: TopCount[]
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
        <CardTitle className="text-base">{title}</CardTitle>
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

function ScopesCard({ scopes, loading }: { scopes?: DashboardScope[]; loading: boolean }) {
  const list = [...(scopes ?? [])].sort((a, b) => (b.percent ?? 0) - (a.percent ?? 0))
  return (
    <Card className="min-w-0 gap-4" data-testid="scopes-card">
      <CardHeader className="flex flex-row items-start justify-between gap-2">
        <div className="space-y-1.5">
          <CardTitle>{t("Étendues DHCP")}</CardTitle>
          <CardDescription>{t("Orange 20 points avant le seuil d'alerte (le repère sur la barre), rouge une fois atteint.")}</CardDescription>
        </div>
        <Link to="/dhcp/scopes" className="inline-flex shrink-0 items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
          {t("Étendues")} <ArrowRight className="size-4" />
        </Link>
      </CardHeader>
      <CardContent>
        {loading ? (
          <Skeleton className="h-16 w-full" />
        ) : list.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("Aucune étendue DHCP pour l'instant.")}</p>
        ) : (
          <ul className="-mx-2 space-y-1">
            {list.map((s) => {
              const tone = scopeTone(s)
              return (
                <li key={s.id}>
                  <Link
                    to={`/dhcp/scopes/${encodeURIComponent(s.id ?? "")}/map`}
                    className="block space-y-1.5 rounded-md px-2 py-1.5 transition-colors hover:bg-muted/50 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
                    data-testid={`scope-${s.id}`}
                  >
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
                      <span className="hidden min-w-0 truncate font-mono text-xs text-muted-foreground sm:inline">{s.network}</span>
                      <span className="ml-auto shrink-0 text-xs text-muted-foreground tabular-nums">
                        {fmtInt.format(s.used ?? 0)} / {fmtInt.format(s.size ?? 0)}
                      </span>
                      <span
                        className={cn("w-11 shrink-0 text-right text-sm tabular-nums", tone === "alert" ? cn("font-medium", usageToneClass.alert.text) : "text-muted-foreground")}
                      >
                        {formatPct(s.percent)}
                      </span>
                    </div>
                    <UsageBar percent={s.percent} alert={s.alert} threshold={s.alertThreshold || 80} label={t("Remplissage de {n}", { n: s.name ?? "" })} />
                  </Link>
                </li>
              )
            })}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}

function HaCard({ ha }: { ha: DashboardHa }) {
  const gaps = ha.gaps ?? 0
  const nodes = ha.nodes ?? []
  const unknown = ha.unknownLeases ?? 0
  const total = nodes.reduce((a, n) => a + (n.leases ?? 0), 0) + unknown
  const splitLabel = t("Baux actifs : {list}", { list: nodes.map((n) => `${n.name} ${n.leases ?? 0}`).join(", ") }) + (unknown ? t(", sans nœud connu {n}", { n: unknown }) : "")
  return (
    <Link to="/cluster" data-testid="ha-card" className="block rounded-xl focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none">
      <Card className="gap-3 transition-colors hover:bg-muted/40">
        <CardHeader className="flex flex-row items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <HeartPulse className="size-4 text-muted-foreground" /> {t("Haute disponibilité")}
          </CardTitle>
          <ClusterRoleBadge role={(ha.role as ClusterRole) || undefined} />
        </CardHeader>
        <CardContent>
          <ul className="space-y-1 text-sm">
            <li>
              <StatusDot tone={ha.peerOnline ? "ok" : "error"} label={ha.peerOnline ? t("Autre nœud en ligne") : t("Autre nœud hors ligne")} />
            </li>
            {ha.witnessMode !== "none" && (
              <li>
                {ha.witnessChecked || ha.role === "primary" ? (
                  <StatusDot tone={ha.witnessReachable ? "ok" : "error"} label={ha.witnessReachable ? t("Témoin joignable") : t("Témoin injoignable")} />
                ) : (
                  // A secondary does not contact a witness container: nothing to report here.
                  <StatusDot tone="off" label={t("Témoin suivi par le primaire")} />
                )}
              </li>
            )}
            <li className={cn(gaps > 0 && "text-warning")}>
              <StatusDot tone={gaps > 0 ? "warning" : "ok"} label={gaps === 0 ? t("Aucun écart") : t(gaps > 1 ? "{n} écarts" : "{n} écart", { n: gaps })} />
            </li>
            {ha.lastSync && <li className="pl-4 text-xs text-muted-foreground">{t("Dernière synchro {t}", { t: sinceLabel(ha.lastSync) })}</li>}
          </ul>
          {total > 0 && (
            <div className="mt-3 space-y-1" data-testid="ha-split">
              <div className="text-xs text-muted-foreground">{t("Baux actifs servis par nœud")}</div>
              <div className="flex h-5 overflow-hidden rounded-md text-[11px] font-medium text-white" role="img" aria-label={splitLabel}>
                {nodes.map((n, i) =>
                  n.leases ? (
                    <div
                      key={n.name ?? i}
                      className={cn("flex min-w-0 items-center justify-center truncate px-1", i % 2 === 0 ? "bg-blue-700" : "bg-violet-700")}
                      style={{ width: `${((n.leases ?? 0) / total) * 100}%` }}
                      title={`${n.name} : ${n.leases}`}
                    >
                      {n.name} · {fmtInt.format(n.leases ?? 0)}
                    </div>
                  ) : null,
                )}
                {unknown > 0 && (
                  <div className="flex items-center justify-center bg-muted-foreground/40 px-1 text-foreground" style={{ width: `${(unknown / total) * 100}%` }} title={t("Baux donnés par une version précédente")}>
                    ?
                  </div>
                )}
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </Link>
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

/** Query types over 24 h, each one a link to the logs filtered on it. */
function TypesCard({ items, total, loading }: { items?: TopCount[]; total: number; loading: boolean }) {
  const list = (items ?? []).slice(0, 8)
  const max = Math.max(1, ...list.map((t) => t.count ?? 0))
  return (
    <Card className="min-w-0 gap-3" data-testid="types-card">
      <CardHeader>
        <CardTitle className="text-base">{t("Types de requêtes (24 h)")}</CardTitle>
      </CardHeader>
      <CardContent>
        {loading ? (
          <Skeleton className="h-24 w-full" />
        ) : list.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("Rien pour l'instant.")}</p>
        ) : (
          <ul className="-mx-2 space-y-0.5">
            {list.map((x) => (
              <li key={x.name}>
                <Link
                  to={`/logs?tab=dns&period=24h&type=${encodeURIComponent(x.name ?? "")}`}
                  aria-label={t("Voir les requêtes {n} ({c})", { n: x.name ?? "", c: fmtInt.format(x.count ?? 0) })}
                  className="flex items-center gap-3 rounded-md px-2 py-1 text-sm transition-colors hover:bg-muted/60 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
                >
                  <span className="w-14 shrink-0 font-mono text-xs">{x.name}</span>
                  <span className="h-1.5 flex-1 rounded-full bg-muted" aria-hidden>
                    <span className="block h-1.5 rounded-full bg-series-1" style={{ width: `${((x.count ?? 0) / max) * 100}%` }} />
                  </span>
                  <span className="w-14 shrink-0 text-right text-xs text-muted-foreground tabular-nums">{fmtInt.format(x.count ?? 0)}</span>
                  <span className="w-12 shrink-0 text-right text-xs tabular-nums">{total ? formatPct(((x.count ?? 0) / total) * 100) : "—"}</span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}

function ForwardersCard({ list }: { list: DashboardForwarder[] }) {
  return (
    <Card className="min-w-0 gap-3" data-testid="forwarders-card">
      <CardHeader className="flex flex-row items-start justify-between gap-2">
        <div className="space-y-1.5">
          <CardTitle className="text-base">{t("Redirecteurs")}</CardTitle>
          <CardDescription>{t("État maintenant ; disponibilité et temps de réponse sur 24 h.")}</CardDescription>
        </div>
        <Link to="/dns/forwarders" className="inline-flex shrink-0 items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
          {t("Redirecteurs")} <ArrowRight className="size-4" />
        </Link>
      </CardHeader>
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

function BlockingCard({ b }: { b: DashboardBlocking }) {
  return (
    <Link to="/blocking" data-testid="blocking-card" className="block rounded-xl focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none">
      <Card className="gap-3 transition-colors hover:bg-muted/40">
        <CardHeader className="flex flex-row items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldBan className="size-4 text-muted-foreground" /> {t("Blocage")}
          </CardTitle>
          {b.paused ? (
            <Badge variant="outline" className="border-warning/50 text-warning">
              <CirclePause /> {t("en pause")}
            </Badge>
          ) : (
            <Badge variant="outline" className="border-success/40 text-success">
              <ShieldBan /> {t("actif")}
            </Badge>
          )}
        </CardHeader>
        <CardContent>
          <div className="text-3xl font-semibold tracking-tight">{formatPct(b.percent)}</div>
          <p className="mt-1 text-xs text-muted-foreground">
            {t("Requêtes bloquées : {b} sur {q}", { b: fmtInt.format(b.blocked ?? 0), q: fmtInt.format(b.queries ?? 0) })}
          </p>
        </CardContent>
      </Card>
    </Link>
  )
}

/** Red line when some DNS listening addresses failed (port already used...). Live (dashboard stream). */
function ListenerAlert({ listeners }: { listeners?: DnsListener[] }) {
  const failed = (listeners ?? []).filter((l) => l.state !== "listening")
  if (failed.length === 0) return null
  return (
    <Alert variant="destructive" className="mb-4" data-testid="listener-alert">
      <TriangleAlert />
      <AlertTitle>
        {t(failed.length > 1 ? "{n} écoutes DNS en erreur" : "{n} écoute DNS en erreur", { n: failed.length })}
      </AlertTitle>
      <AlertDescription>
        <p>
          {serverText(failed[0].error) || `${failed[0].address} (${failed[0].protocol})`}{" "}
          <Link to="/interfaces" className="underline underline-offset-4">
            {t("Voir les interfaces")}
          </Link>
        </p>
      </AlertDescription>
    </Alert>
  )
}

type Step = { label: string; done: boolean; to?: string; note?: string }

/** First steps checklist; hidden once everything is done. */
function GettingStarted({ dashboard }: { dashboard?: Dashboard }) {
  const user = useCurrentUser()
  const me = useQuery(meQuery)
  const isAdmin = can(user?.role, "admin")
  const [closed, close] = useDismissed("leazone.gettingStarted")
  if (!me.data || !dashboard) return null

  // Certificate, listeners and forwarders come with the live dashboard: a step done elsewhere is ticked at once.
  const setup = dashboard.setup
  const listening = (setup?.dnsListeners ?? []).some((l) => l.state === "listening")
  const forwarders = !!setup?.recursive || (dashboard.forwarders?.length ?? 0) > 0
  const scopes = (dashboard.dhcp?.scopes?.length ?? 0) > 0
  const adminStep = (label: string, done: boolean, to: string): Step => ({
    label,
    done,
    to: isAdmin ? to : undefined,
    note: !isAdmin && !done ? t("Administrateur") : undefined,
  })
  const certificate = t("Importer un certificat")
  const steps: Step[] = [
    { label: t("Configurer le MFA"), done: !!me.data.totpEnabled || (me.data.passkeyCount ?? 0) > 0, to: "/account?tab=passkeys" },
    adminStep(certificate, !setup?.selfSignedCertificate, "/settings?tab=https"),
    adminStep(t("Activer le DNS sur une interface"), listening, "/interfaces"),
    adminStep(t("Ajouter un redirecteur (ex. : Quad9)"), forwarders, "/dns/forwarders?new=1"),
    adminStep(t("Créer une étendue DHCP"), scopes, "/dhcp/scopes?new=1"),
  ]
  // The certificate alone does not keep the card: the health line says it already.
  if (closed || steps.every((s) => s.done || s.label === certificate)) return null
  const left = steps.filter((s) => !s.done).length

  return (
    <Card className="mb-6 gap-4" data-testid="getting-started">
      <CardHeader>
        <CardTitle>{user?.username ? t("Bien démarrer, {u}", { u: user.username }) : t("Bien démarrer")}</CardTitle>
        <CardDescription>
          {t("Quelques étapes pour finir l'installation de Leazone.")} {t(left > 1 ? "{n} étapes restantes." : "{n} étape restante.", { n: left })}
        </CardDescription>
        <CardAction>
          <Button variant="ghost" size="icon-sm" aria-label={t("Masquer « Bien démarrer »")} title={t("Masquer « Bien démarrer »")} onClick={close}>
            <X />
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent>
        <ul className="grid gap-x-6 sm:grid-cols-2 xl:grid-cols-3">
          {steps.map((s) => {
            const Icon = s.done ? CircleCheck : Circle
            const body = (
              <>
                <Icon className={cn("size-5 shrink-0", s.done ? "text-success" : "text-muted-foreground")} />
                <span className={cn("flex-1 text-sm", s.done && "text-muted-foreground line-through")}>{s.label}</span>
                {s.note && <Badge variant="secondary">{s.note}</Badge>}
                {s.to && !s.done && <ArrowRight className="size-4 text-muted-foreground" />}
              </>
            )
            return (
              <li key={s.label}>
                {s.to && !s.done ? (
                  <Link to={s.to} className="-mx-2 flex items-center gap-3 rounded-md px-2 py-2 transition-colors hover:bg-muted/50">
                    {body}
                  </Link>
                ) : (
                  <div className="flex items-center gap-3 py-2">{body}</div>
                )}
              </li>
            )
          })}
        </ul>
      </CardContent>
    </Card>
  )
}
