import { useQuery } from "@tanstack/react-query"
import { Download, Info, TriangleAlert } from "lucide-react"
import { useSearchParams } from "react-router"
import { statsQuery } from "@/api/queries"
import type { Stats, StatsPeriod } from "@/api/types"
import { PageHeader } from "@/components/page-header"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { downloadCsv, fileDate } from "@/lib/csv"
import { countLabel } from "@/lib/dhcp"
import { day } from "./common"
import { DhcpStats } from "./dhcp-tab"
import { DnsStats } from "./dns-tab"
import { HaStats } from "./ha-tab"

/* Statistics of this node over 24 h to 90 days (hourly aggregates saved by the server). */

const periods: { value: StatsPeriod; label: string }[] = [
  { value: "24h", label: "24 h" },
  { value: "7d", label: "7 j" },
  { value: "30d", label: "30 j" },
  { value: "90d", label: "90 j" },
]

export default function StatsPage() {
  const [params, setParams] = useSearchParams()
  const t = params.get("tab")
  const p = params.get("period")
  const period: StatsPeriod = periods.some((x) => x.value === p) ? (p as StatsPeriod) : "7d"
  const node = params.get("node") || "all"
  const q = useQuery({ ...statsQuery(period, node), placeholderData: (prev) => prev })
  const s = q.data
  const tab = t === "dhcp" ? "dhcp" : t === "ha" && s?.cluster !== false ? "ha" : "dns"
  const missing = (s?.nodes ?? []).filter((n) => !n.included)
  const scopeName =
    !s?.cluster || s.scope === "self"
      ? `ce nœud (${s?.node || "?"})`
      : s.scope === "all"
        ? `tout le cluster (${(s.nodes ?? []).filter((n) => n.included).length} nœud${(s.nodes ?? []).filter((n) => n.included).length > 1 ? "s" : ""})`
        : `le nœud ${(s.nodes ?? []).find((n) => n.id === s.scope)?.name ?? s.scope}`
  const set = (k: string, v: string) => {
    const next = new URLSearchParams(params)
    next.set(k, v)
    setParams(next, { replace: true })
  }

  return (
    <>
      <PageHeader
        title="Statistiques"
        description={
          s ? (
            <span data-testid="stats-note">
              {scopeName.charAt(0).toUpperCase() + scopeName.slice(1)} · une valeur par {s.bucketSeconds && s.bucketSeconds >= 86400 ? "jour" : "heure"} · historique gardé{" "}
              {countLabel(s.retentionDays ?? 0, "jour", "jours")}
              {s.since ? `, données depuis le ${day(s.since)}` : ""}
              {s.previous?.since ? ` · ▲▼ : écart avec les ${periods.find((x) => x.value === period)?.label} d'avant` : ""}
            </span>
          ) : (
            "DNS et DHCP sur une période."
          )
        }
        actions={
          <>
            {s?.cluster && (
              <Select value={node} onValueChange={(v) => set("node", v)}>
                <SelectTrigger className="w-48" aria-label="Nœud" size="sm">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">Tout le cluster</SelectItem>
                  {(s.nodes ?? []).map((n) => (
                    <SelectItem key={n.id || "self"} value={n.self ? "self" : (n.id ?? "")}>
                      {n.name}
                      {n.self ? " (ce nœud)" : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}
            <Tabs value={period} onValueChange={(v) => set("period", v)}>
              <TabsList aria-label="Période">
                {periods.map((x) => (
                  <TabsTrigger key={x.value} value={x.value} className="px-3">
                    {x.label}
                  </TabsTrigger>
                ))}
              </TabsList>
            </Tabs>
            <Button variant="outline" size="sm" disabled={!s} onClick={() => s && exportCsv(s, tab)}>
              <Download /> Exporter CSV
            </Button>
          </>
        }
      />
      {q.isError && (
        <Alert variant="destructive" className="mb-4">
          <TriangleAlert />
          <AlertTitle>Statistiques indisponibles</AlertTitle>
          <AlertDescription>{q.error instanceof Error ? q.error.message : "Erreur inconnue."} Nouvel essai dans une minute.</AlertDescription>
        </Alert>
      )}
      {missing.length > 0 && (
        <Alert className="mb-4 border-warning/50" data-testid="stats-missing-nodes">
          <TriangleAlert className="text-warning" />
          <AlertTitle>Statistiques incomplètes</AlertTitle>
          <AlertDescription>
            {missing.map((n) => `${n.name} : ${n.error}`).join(" · ")}. Les chiffres ci-dessous ne comptent pas ce nœud.
          </AlertDescription>
        </Alert>
      )}
      {s && !s.names && (
        <Alert className="mb-4">
          <Info />
          <AlertTitle>Journal des requêtes DNS désactivé</AlertTitle>
          <AlertDescription>
            Les noms de domaines et de clients ne sont pas enregistrés : les classements ne couvrent que les dernières 24 heures. Les compteurs, eux,
            couvrent toute la période.
          </AlertDescription>
        </Alert>
      )}
      {s && !s.since && (
        <Card className="mb-4 py-4">
          <CardContent className="text-sm text-muted-foreground">
            Pas encore de données sur cette période. Le serveur enregistre les statistiques heure par heure, au fil des requêtes.
          </CardContent>
        </Card>
      )}
      {/* Nothing loaded: only the error above, not a page of zeros. */}
      {(s || !q.isError) && (
        <Tabs value={tab} onValueChange={(v) => set("tab", v)}>
          <TabsList>
            <TabsTrigger value="dns">DNS</TabsTrigger>
            <TabsTrigger value="dhcp">DHCP</TabsTrigger>
            {s?.cluster && <TabsTrigger value="ha">Haute disponibilité</TabsTrigger>}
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
      ["debut", ...nodes.flatMap((n) => [`primaire_pct ${n.name}`, `pair_pct ${n.name}`, `temoin_pct ${n.name}`, `baux ${n.name}`])],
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
        "debut",
        "requetes",
        "cache",
        "cache_perime",
        "local",
        "redirecteurs",
        "bloquees",
        "refusees_erreurs",
        "nxdomain",
        "servfail",
        "latence_p50_ms",
        "latence_p95_ms",
        ...(s.dns?.typeNames ?? []).map((t) => `type ${t === "OTHER" ? "autres" : t}`),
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
    ["debut", "offres", "attributions", "refus", "liberations", "conflits", "expirations", "ignorees", ...scopes.map((x) => `utilisees ${x.name}`)],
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
