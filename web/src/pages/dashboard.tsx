import type * as React from "react"
import { Link } from "react-router"
import { useQuery } from "@tanstack/react-query"
import {
  ArrowRight,
  BadgeCheck,
  ChartArea,
  Circle,
  CircleCheck,
  Forward,
  Globe,
  type LucideIcon,
  Network,
  Rocket,
  Server,
  TriangleAlert,
  X,
} from "lucide-react"
import { meQuery } from "@/api/queries"
import type { Dashboard, DnsListener } from "@/api/types"
import { IconTile } from "@/components/icon-tile"
import { PageHeader } from "@/components/page-header"
import { QueryChart } from "@/components/query-chart"
import type { DotTone } from "@/components/status-dot"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { useDismissed } from "@/hooks/use-dismissed"
import { useDashboard } from "@/hooks/use-dashboard"
import { useCurrentUser } from "@/hooks/use-session"
import { humanDuration } from "@/lib/dns"
import { healthItems, healthSummary, type HealthItem } from "@/lib/health"
import { hhmm } from "@/lib/logs"
import { can } from "@/lib/permissions"
import { useDashboardLayout, type BlockId } from "@/lib/dashboard-layout"
import { BlockingCard, ForwardersCard, HaCard, Kpis, LeasesCard, MoreHeader, ScopesCard, Tops, TypesCard } from "./dashboard-blocks"
import { CustomizeDashboard } from "./dashboard-customize"
import { cn } from "@/lib/utils"
import { t } from "@/lib/i18n"
import { serverText } from "@/lib/server-text"

const wide = "@4xl:basis-[58%]"
const narrow = "@4xl:basis-[30%]"
const blockWidth: Partial<Record<BlockId, string>> = {
  chart: wide,
  dhcp: narrow,
  types: narrow,
  leases: wide,
  forwarders: wide,
  cluster: narrow,
  blocked: narrow,
}

/* Dashboard of this node: live figures from the /events stream (polling as a fallback). */

export default function DashboardPage() {
  const dash = useDashboard()
  const d = dash.data
  const blocking = d?.blocking ?? null
  // Polling failed while the stream is down: the figures shown are those of the last answer.
  const stale = dash.isError && !dash.live && !!d
  const [layout, setLayout] = useDashboardLayout()

  const blocks: Record<BlockId, React.ReactNode> = {
    kpis: <Kpis d={d} blocking={!!blocking} />,
    chart: (
      <Card className="gap-4" data-testid="queries-chart">
        <MoreHeader icon={ChartArea} title={t("Requêtes DNS (dernière heure)")} description={t("Une valeur par minute.")} to="/stats" more={t("Statistiques détaillées")} />
        <CardContent>
          {d ? (
            <div className={cn("transition-opacity", dash.isFetching && !dash.live && "opacity-90")}>
              <QueryChart points={d.dns?.series ?? []} showBlocked={!!blocking} />
            </div>
          ) : (
            <Skeleton className="h-[270px] w-full" />
          )}
        </CardContent>
      </Card>
    ),
    dhcp: <ScopesCard scopes={d?.dhcp?.scopes} loading={!d} />,
    types: <TypesCard items={d?.dns?.types24h} total={d?.dns?.queries24h ?? 0} loading={!d} />,
    leases: <LeasesCard />,
    tops: <Tops d={d} blocking={!!blocking} />,
    forwarders: (d?.forwarders?.length ?? 0) > 0 && <ForwardersCard list={d?.forwarders ?? []} />,
    cluster: d?.ha && <HaCard ha={d.ha} />,
    blocked: blocking && <BlockingCard b={blocking} />,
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
      {/* Two blocks a row, more or less wide. Alone on its row (order, hidden blocks), a block takes all of it. */}
      <div className="@container">
        <div className="flex flex-wrap gap-4">
          {layout.order
            .filter((id) => !layout.hidden.includes(id) && blocks[id])
            .map((id) => (
              <section key={id} data-block={id} className={cn("min-w-0 grow basis-full [&>*]:h-full", blockWidth[id])}>
                {blocks[id]}
              </section>
            ))}
        </div>
      </div>
      {layout.hidden.length === layout.order.length && (
        <p className="text-sm text-muted-foreground">{t("Tous les blocs sont cachés : utilisez « Personnaliser » pour en afficher.")}</p>
      )}
    </>
  )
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

const healthIcon: Record<HealthItem["id"], LucideIcon> = {
  dns: Globe,
  forwarders: Forward,
  dhcp: Network,
  cluster: Server,
  certificate: BadgeCheck,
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
  if (!d) return <Skeleton className="mb-4 h-20 w-full rounded-xl" />
  const items = healthItems(d)
  // Server unreachable: the last answer says nothing of now, so nothing is green.
  const sum = stale ? ({ tone: "off", title: t("Dernier état connu"), text: t("serveur injoignable") } as const) : healthSummary(items)
  const Icon = sum.tone === "ok" ? CircleCheck : TriangleAlert
  return (
    <Card className="mb-4 gap-0 overflow-hidden py-0 xl:flex-row xl:items-stretch" data-testid="health" data-tone={sum.tone}>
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
              <IconTile icon={healthIcon[i.id]} tone={stale ? "off" : i.tone} />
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
    <Card className="mb-4 gap-4" data-testid="getting-started">
      <CardHeader>
        <CardTitle icon={Rocket}>{user?.username ? t("Bien démarrer, {u}", { u: user.username }) : t("Bien démarrer")}</CardTitle>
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
