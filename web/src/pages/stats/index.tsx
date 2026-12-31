import { useQuery } from "@tanstack/react-query"
import { Download, Globe, HeartPulse, Info, Network, TriangleAlert } from "lucide-react"
import { useSearchParams } from "react-router"
import { clusterQuery, statsQuery } from "@/api/queries"
import type { Stats, StatsPeriod } from "@/api/types"
import { PageHeader } from "@/components/page-header"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { downloadCsv, fileDate } from "@/lib/csv"
import { countLabel } from "@/lib/dhcp"
import { errorMessage } from "@/lib/errors"
import { t, tr } from "@/lib/i18n"
import { statsNode, statsNodes } from "@/lib/stats-nodes"
import { serverText } from "@/lib/server-text"
import { day } from "./common"
import { DhcpStats } from "./dhcp-tab"
import { DnsStats } from "./dns-tab"
import { HaStats } from "./ha-tab"

/* Statistics of this node over 24 h to 90 days (hourly aggregates saved by the server). */

const periods: { value: StatsPeriod; label: string }[] = [
  { value: "24h", label: "24 h" },
  { value: "7d", label: tr("7 j", "7 d") },
  { value: "30d", label: tr("30 j", "30 d") },
  { value: "90d", label: tr("90 j", "90 d") },
]

export default function StatsPage() {
  const [params, setParams] = useSearchParams()
  const tabParam = params.get("tab")
  const p = params.get("period")
  const period: StatsPeriod = periods.some((x) => x.value === p) ? (p as StatsPeriod) : "7d"
  // The nodes come from the cluster state: the statistics only list the ones asked for.
  const cluster = useQuery(clusterQuery)
  const nodes = statsNodes(cluster.data)
  const asked = params.get("node") || "all"
  const node = statsNode(asked, cluster.data)
  const q = useQuery({
    ...statsQuery(period, node),
    placeholderData: (prev) => prev,
    // A node id is checked first: the server refuses an unknown one.
    enabled: asked === "all" || asked === "self" || !cluster.isPending,
  })
  const s = q.data
  const tab = tabParam === "dhcp" ? "dhcp" : tabParam === "ha" && s?.cluster !== false ? "ha" : "dns"
  const missing = (s?.nodes ?? []).filter((n) => !n.included)
  const counted = (s?.nodes ?? []).length - missing.length
  const scopeName =
    !s?.cluster || s.scope === "self"
      ? t("ce nœud ({n})", { n: s?.node || "?" })
      : s.scope === "all"
        ? t("tout le cluster ({n})", { n: countLabel(counted, t("nœud"), t("nœuds")) })
        : t("le nœud {n}", { n: (s.nodes ?? []).find((n) => n.id === s.scope)?.name ?? s.scope ?? "" })
  const set = (k: string, v: string) => {
    const next = new URLSearchParams(params)
    next.set(k, v)
    setParams(next, { replace: true })
  }

  return (
    <>
      <PageHeader
        title={t("Statistiques")}
        description={
          s ? (
            <span data-testid="stats-note">
              {scopeName.charAt(0).toUpperCase() + scopeName.slice(1)}{" "}
              {s.bucketSeconds && s.bucketSeconds >= 86400 ? t("· une valeur par jour · historique gardé") : t("· une valeur par heure · historique gardé")}{" "}
              {countLabel(s.retentionDays ?? 0, t("jour"), t("jours"))}
              {s.since ? t(", données depuis le {d}", { d: day(s.since) }) : ""}
              {s.previous?.since ? t(" · ▲▼ : écart avec les {p} d'avant", { p: periods.find((x) => x.value === period)?.label ?? "" }) : ""}
            </span>
          ) : (
            t("DNS et DHCP sur une période.")
          )
        }
        actions={
          <>
            {nodes.length > 0 && (
              <Select value={node} onValueChange={(v) => set("node", v)}>
                <SelectTrigger className="w-48" aria-label={t("Nœud")} size="sm">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("Tout le cluster")}</SelectItem>
                  {nodes.map((n) => (
                    <SelectItem key={n.value} value={n.value}>
                      {n.name}
                      {n.self ? t(" (ce nœud)") : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}
            <Tabs value={period} onValueChange={(v) => set("period", v)}>
              <TabsList aria-label={t("Période")}>
                {periods.map((x) => (
                  <TabsTrigger key={x.value} value={x.value} className="px-3">
                    {x.label}
                  </TabsTrigger>
                ))}
              </TabsList>
            </Tabs>
            <Button variant="outline" size="sm" disabled={!s} onClick={() => s && exportCsv(s, tab)}>
              <Download /> {t("Exporter CSV")}
            </Button>
          </>
        }
      />
      {q.isError && (
        <Alert variant="destructive" className="mb-4">
          <TriangleAlert />
          <AlertTitle>{t("Statistiques indisponibles")}</AlertTitle>
          <AlertDescription>{errorMessage(q.error)} {t("Nouvel essai dans une minute.")}</AlertDescription>
        </Alert>
      )}
      {missing.length > 0 && (
        <Alert className="mb-4 border-warning/50" data-testid="stats-missing-nodes">
          <TriangleAlert className="text-warning" />
          <AlertTitle>{t("Statistiques incomplètes")}</AlertTitle>
          <AlertDescription>
            {missing.map((n) => t("{a} : {e}", { a: n.name ?? "", e: serverText(n.error ?? "") })).join(" · ")}. {t("Les chiffres ci-dessous ne comptent pas ce nœud.")}
          </AlertDescription>
        </Alert>
      )}
      {s && !s.names && (
        <Alert className="mb-4">
          <Info />
          <AlertTitle>{t("Journal des requêtes DNS désactivé")}</AlertTitle>
          <AlertDescription>
            {t(
              "Les noms de domaines et de clients ne sont pas enregistrés : les classements ne couvrent que les dernières 24 heures. Les compteurs, eux, couvrent toute la période.",
            )}
          </AlertDescription>
        </Alert>
      )}
      {s && !s.since && (
        <Card className="mb-4 py-4">
          <CardContent className="text-sm text-muted-foreground">
            {t(
              "Pas encore de données sur cette période. Le serveur enregistre les statistiques heure par heure, au fil des requêtes.",
            )}
          </CardContent>
        </Card>
      )}
      {/* Nothing loaded: only the error above, not a page of zeros. */}
      {(s || !q.isError) && (
        <Tabs value={tab} onValueChange={(v) => set("tab", v)}>
          <TabsList>
            <TabsTrigger value="dns">
              <Globe /> DNS
            </TabsTrigger>
            <TabsTrigger value="dhcp">
              <Network /> DHCP
            </TabsTrigger>
            {s?.cluster && (
              <TabsTrigger value="ha">
                <HeartPulse /> {t("Haute disponibilité")}
              </TabsTrigger>
            )}
          </TabsList>
          <TabsContent value="dns" className="mt-4">
            <DnsStats s={s} loading={q.isPending} />
          </TabsContent>
          <TabsContent value="dhcp" className="mt-4">
            <DhcpStats s={s} loading={q.isPending} />
          </TabsContent>
          {s?.cluster && (
            <TabsContent value="ha" className="mt-4">
              <HaStats s={s} loading={q.isPending} />
            </TabsContent>
          )}
        </Tabs>
      )}
    </>
  )
}

function exportCsv(s: Stats, tab: "dns" | "dhcp" | "ha") {
  const who = s.scope === "all" && s.cluster ? "cluster" : s.node || "noeud"
  const name = `leazone-${who}-${tab}-${s.period}-${fileDate()}.csv`
  if (tab === "ha") {
    const nodes = s.ha ?? []
    downloadCsv(
      name,
      [
        tr("debut", "start"),
        ...nodes.flatMap((n) => [
          `${tr("primaire_pct", "primary_pct")} ${n.name}`,
          `${tr("pair_pct", "peer_pct")} ${n.name}`,
          `${tr("temoin_pct", "witness_pct")} ${n.name}`,
          `${tr("baux", "leases")} ${n.name}`,
        ]),
      ],
      (nodes[0]?.series ?? []).map((p, i) => [
        p.t,
        ...nodes.flatMap((n) => {
          const x = n.series?.[i]
          return [x?.primaryPct, x?.peerUpPct, x?.witnessPct, x?.leases]
        }),
      ]),
    )
    return
  }
  if (tab === "dns") {
    downloadCsv(
      name,
      [
        tr("debut", "start"),
        tr("requetes", "queries"),
        "cache",
        tr("cache_perime", "stale_cache"),
        "local",
        tr("redirecteurs", "forwarders"),
        tr("bloquees", "blocked"),
        tr("refusees_erreurs", "refused_errors"),
        "nxdomain",
        "servfail",
        tr("latence_p50_ms", "latency_p50_ms"),
        tr("latence_p95_ms", "latency_p95_ms"),
        ...(s.dns?.typeNames ?? []).map((t) => `type ${t === "OTHER" ? tr("autres", "others") : t}`),
      ],
      (s.dns?.series ?? []).map((p, i) => [
        p.t,
        p.queries,
        p.cached,
        p.stale,
        p.local,
        p.forwarded,
        p.blocked,
        p.other,
        p.nxdomain,
        p.servfail,
        p.latencyP50Ms,
        p.latencyP95Ms,
        ...(s.dns?.typeNames ?? []).map((t) => s.dns?.typeSeries?.[i]?.counts?.[t] ?? 0),
      ]),
    )
    return
  }
  const scopes = s.scopes ?? []
  const hist = new Map((s.dhcp?.scopes ?? []).map((h) => [h.id, h.series ?? []]))
  downloadCsv(
    name,
    [
      ...tr(
        ["debut", "offres", "attributions", "refus", "liberations", "conflits", "expirations", "ignorees"],
        ["start", "offers", "assignments", "refusals", "releases", "conflicts", "expirations", "ignored"],
      ),
      ...scopes.map((x) => `${tr("utilisees", "used")} ${x.name}`),
    ],
    (s.dhcp?.series ?? []).map((p, i) => [
      p.t,
      p.offer,
      p.ack,
      p.nak,
      p.release,
      p.decline,
      p.expire,
      p.ignored,
      ...scopes.map((x) => hist.get(x.id)?.[i]?.used ?? null),
    ]),
  )
}
