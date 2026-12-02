import { useQuery } from "@tanstack/react-query"
import { Download, Info, TriangleAlert } from "lucide-react"
import { useSearchParams } from "react-router"
import { statsQuery } from "@/api/queries"
import type { Stats, StatsPeriod } from "@/api/types"
import { PageHeader } from "@/components/page-header"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { day, downloadCsv } from "./common"
import { DhcpStats } from "./dhcp-tab"
import { DnsStats } from "./dns-tab"

/* Statistics of this node over 24 h to 90 days (hourly aggregates saved by the server). */

const periods: { value: StatsPeriod; label: string }[] = [
  { value: "24h", label: "24 h" },
  { value: "7d", label: "7 j" },
  { value: "30d", label: "30 j" },
  { value: "90d", label: "90 j" },
]

export default function StatsPage() {
  const [params, setParams] = useSearchParams()
  const tab = params.get("tab") === "dhcp" ? "dhcp" : "dns"
  const p = params.get("period")
  const period: StatsPeriod = periods.some((x) => x.value === p) ? (p as StatsPeriod) : "7d"
  const q = useQuery({ ...statsQuery(period), placeholderData: (prev) => prev })
  const s = q.data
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
              Ce nœud ({s.node || "?"}) · une valeur par {s.bucketSeconds && s.bucketSeconds >= 86400 ? "jour" : "heure"} · historique gardé{" "}
              {s.retentionDays} jours
              {s.since ? `, données depuis le ${day(s.since)}` : ""}
            </span>
          ) : (
            "DNS et DHCP sur une période."
          )
        }
        actions={
          <>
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
      <Tabs value={tab} onValueChange={(v) => set("tab", v)}>
        <TabsList>
          <TabsTrigger value="dns">DNS</TabsTrigger>
          <TabsTrigger value="dhcp">DHCP</TabsTrigger>
        </TabsList>
        <TabsContent value="dns" className="mt-4">
          <DnsStats s={s} loading={q.isPending} />
        </TabsContent>
        <TabsContent value="dhcp" className="mt-4">
          <DhcpStats s={s} loading={q.isPending} />
        </TabsContent>
      </Tabs>
    </>
  )
}

function exportCsv(s: Stats, tab: "dns" | "dhcp") {
  const name = `leazone-${s.node || "noeud"}-${tab}-${s.period}-${new Date().toISOString().slice(0, 10)}.csv`
  if (tab === "dns") {
    downloadCsv(
      name,
      ["debut", "requetes", "cache", "local", "redirecteurs", "bloquees", "refusees_erreurs", "nxdomain", "servfail", "latence_p50_ms", "latence_p95_ms"],
      (s.dns?.series ?? []).map((p) => [
        p.t,
        p.queries,
        p.cached,
        p.local,
        p.forwarded,
        p.blocked,
        p.other,
        p.nxdomain,
        p.servfail,
        p.latencyP50Ms,
        p.latencyP95Ms,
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
