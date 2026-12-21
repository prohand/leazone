import * as React from "react"
import { Link, useNavigate, useParams } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { ArrowLeft, BookmarkCheck, MonitorSmartphone, Search, Timer, TriangleAlert } from "lucide-react"
import { api, isApiError, ProblemType } from "@/api/client"
import { leasesQuery, qk, reservationsQuery } from "@/api/queries"
import { ModeBadge } from "@/components/dhcp"
import { LoadError } from "@/components/form-field"
import { PageHeader } from "@/components/page-header"
import { BlockSpinner } from "@/components/spinner"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { clientPath } from "@/lib/clients"
import { fmtInt, formatPercent, vlanLabel } from "@/lib/dhcp"
import { formatRelativeShort } from "@/lib/format"
import { t } from "@/lib/i18n"
import { buildScopeMap, cellKinds, cellLabel, cellText, type Cell, type CellKind } from "@/lib/ipmap"
import { useCustomTitle } from "@/lib/page-title"
import { cn } from "@/lib/utils"

export const cellClass: Record<CellKind, string> = {
  bound: "bg-brand text-background border-brand",
  offered: "bg-brand/35 border-brand/50",
  reserved: "border-2 border-brand bg-background",
  free: "bg-success/15 border-success/40",
  declined: "bg-destructive text-background border-destructive",
  excluded: "map-hatch border-border text-muted-foreground",
  outside: "bg-muted/60 border-transparent text-muted-foreground",
  gateway: "bg-foreground text-background border-foreground",
  network: "bg-muted-foreground/30 border-transparent text-muted-foreground",
}

export default function ScopeMapPage() {
  const { id = "" } = useParams()
  const navigate = useNavigate()
  const scope = useQuery({
    queryKey: [...qk.scopes, id],
    queryFn: () => api.get("/dhcp/scopes/{id}", { params: { id } }),
    refetchInterval: 10_000,
  })
  const leases = useQuery(leasesQuery({ scope: id }))
  const reservations = useQuery(reservationsQuery(id))
  const [q, setQ] = React.useState("")
  const [only, setOnly] = React.useState<CellKind | null>(null)
  const [picked, setPicked] = React.useState<Cell | null>(null)
  const [hover, setHover] = React.useState<Cell | null>(null)

  const map = React.useMemo(
    () => (scope.data ? buildScopeMap(scope.data, leases.data?.items ?? [], reservations.data?.items ?? []) : null),
    [scope.data, leases.data, reservations.data],
  )
  useCustomTitle(scope.data?.name && t("{name} · carte", { name: scope.data.name }))

  // Without the leases or the reservations, taken addresses would be drawn as free.
  const failed = [scope, leases, reservations].find((x) => x.isError && !x.data && !isApiError(x.error, ProblemType.notFound))
  if (failed) return <LoadError error={failed.error} onRetry={() => void failed.refetch()} retrying={failed.isFetching} />
  if (scope.isPending || leases.isPending || reservations.isPending) return <BlockSpinner />
  if (!scope.data || !map) {
    return (
      <Alert variant="destructive">
        <TriangleAlert />
        <AlertDescription>{t("Étendue introuvable ou réseau illisible.")}</AlertDescription>
      </Alert>
    )
  }
  const s = scope.data
  const cols = map.cells.length <= 256 ? 16 : map.cells.length <= 1024 ? 32 : 64
  const small = cols > 16
  const needle = q.trim().toLowerCase()
  const match = (c: Cell) => (!needle || cellText(c).includes(needle)) && (!only || c.kind === only)
  const filtering = !!needle || !!only
  // The picked cell follows the refreshes (its lease can change).
  const current = picked ? (map.cells.find((c) => c.n === picked.n) ?? null) : null
  const shown = hover ?? current

  const rows: Cell[][] = []
  for (let i = 0; i < map.cells.length; i += cols) rows.push(map.cells.slice(i, i + cols))

  return (
    <>
      <Button asChild variant="ghost" size="sm" className="mb-2 -ml-2 text-muted-foreground">
        <Link to="/dhcp/scopes">
          <ArrowLeft /> {t("Étendues")}
        </Link>
      </Button>
      <PageHeader
        title={t("Carte · {name}", { name: s.name ?? "" })}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <span className="font-mono">{s.network}</span>
            <span>· {vlanLabel(s.vlanId, s.vlanName)}</span>
            <ModeBadge mode={s.mode} />
            {s.usage && (
              <span>
                {t("· {a} / {b} utilisées ({p})", {
                  a: fmtInt.format(s.usage.used ?? 0),
                  b: fmtInt.format(s.usage.size ?? 0),
                  p: formatPercent(s.usage.percent),
                })}
              </span>
            )}
          </span>
        }
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => navigate(`/dhcp/leases?scope=${encodeURIComponent(id)}`)}>
              <Timer /> {t("Baux")}
            </Button>
            <Button variant="outline" size="sm" onClick={() => navigate(`/dhcp/reservations?scope=${encodeURIComponent(id)}`)}>
              <BookmarkCheck /> {t("Réservations")}
            </Button>
          </>
        }
      />

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-64">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("IP, MAC, nom…")} className="pl-8" aria-label={t("Chercher dans la carte")} />
        </div>
        <div className="flex flex-wrap gap-1.5" role="group" aria-label={t("Légende (cliquer pour filtrer)")}>
          {cellKinds
            .filter((k) => map.counts[k] > 0)
            .map((k) => (
              <button
                key={k}
                type="button"
                aria-pressed={only === k}
                onClick={() => setOnly(only === k ? null : k)}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs transition-colors hover:bg-muted",
                  only === k && "bg-muted ring-2 ring-ring/40",
                )}
              >
                <span className={cn("inline-block size-3 rounded-sm border", cellClass[k])} aria-hidden />
                {cellLabel[k]}
                <span className="text-muted-foreground tabular-nums">{fmtInt.format(map.counts[k])}</span>
              </button>
            ))}
        </div>
      </div>

      {map.truncated && (
        <Alert className="mb-4">
          <TriangleAlert />
          <AlertDescription>
            {t("Réseau très grand : seules les {n} premières adresses de la plage sont dessinées.", { n: fmtInt.format(map.cells.length) })}
          </AlertDescription>
        </Alert>
      )}

      <div className="grid gap-4 xl:grid-cols-[1fr_20rem]">
        <Card className="min-w-0">
          <CardContent className="overflow-x-auto">
            <div className="inline-block min-w-full" onMouseLeave={() => setHover(null)}>
              {rows.map((row) => (
                <div key={row[0].n} className="flex items-center gap-2">
                  <span className={cn("shrink-0 text-right font-mono text-muted-foreground", small ? "w-24 text-[10px]" : "w-28 text-xs")}>{row[0].ip}</span>
                  <div className="grid flex-1 gap-0.5 py-px" style={{ gridTemplateColumns: `repeat(${cols}, minmax(${small ? "0.75rem" : "1.75rem"}, 1fr))` }}>
                    {row.map((c) => {
                      const last = c.ip.slice(c.ip.lastIndexOf(".") + 1)
                      const title = [c.ip, cellLabel[c.kind], c.lease?.hostname || c.reservation?.hostname, c.lease?.mac || c.reservation?.mac]
                        .filter(Boolean)
                        .join(" · ")
                      return (
                        <button
                          key={c.n}
                          type="button"
                          title={title}
                          aria-label={title}
                          data-kind={c.kind}
                          onMouseEnter={() => setHover(c)}
                          onFocus={() => setHover(c)}
                          onClick={() => setPicked(c)}
                          className={cn(
                            "flex aspect-square items-center justify-center rounded-[3px] border font-mono leading-none transition-[opacity,transform] hover:z-10 hover:scale-125 focus-visible:z-10 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none",
                            small ? "text-[0px]" : "text-[10px]",
                            cellClass[c.kind],
                            filtering && !match(c) && "opacity-15",
                            current?.n === c.n && "ring-2 ring-ring ring-offset-1 ring-offset-background",
                          )}
                        >
                          {small ? "" : last}
                        </button>
                      )
                    })}
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
        <Card className="h-fit xl:sticky xl:top-20">
          <CardHeader>
            <CardTitle className="text-base">{shown ? <span className="font-mono">{shown.ip}</span> : t("Détail")}</CardTitle>
          </CardHeader>
          <CardContent>
            {shown ? <CellDetail c={shown} /> : <p className="text-sm text-muted-foreground">{t("Survolez ou cliquez une case pour voir son détail.")}</p>}
          </CardContent>
        </Card>
      </div>
    </>
  )
}

function CellDetail({ c }: { c: Cell }) {
  const mac = c.lease?.mac || c.reservation?.mac
  const name = c.lease?.hostname || c.reservation?.hostname
  return (
    <div className="space-y-3 text-sm">
      <p className="flex items-center gap-2">
        <span className={cn("inline-block size-3 rounded-sm border", cellClass[c.kind])} aria-hidden />
        {cellLabel[c.kind]}
        {c.reservation && c.kind !== "reserved" && <span className="text-brand">{t("· réservée")}</span>}
      </p>
      {(name || mac) && (
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
          {name && (
            <>
              <dt className="text-muted-foreground">{t("Nom")}</dt>
              <dd className="truncate">{name}</dd>
            </>
          )}
          {mac && (
            <>
              <dt className="text-muted-foreground">MAC</dt>
              <dd className="font-mono text-xs">{mac}</dd>
            </>
          )}
          {c.lease?.ends && (
            <>
              <dt className="text-muted-foreground">{t("Fin du bail")}</dt>
              <dd>{formatRelativeShort(c.lease.ends)}</dd>
            </>
          )}
          {c.reservation?.description && (
            <>
              <dt className="text-muted-foreground">{t("Note")}</dt>
              <dd>{c.reservation.description}</dd>
            </>
          )}
        </dl>
      )}
      {c.kind === "outside" && <p className="text-muted-foreground">{t("Hors de la plage distribuée : bonne place pour une IP fixe.")}</p>}
      {c.kind === "declined" && <p className="text-muted-foreground">{t("Une autre machine répond sur cette adresse, ou un client l'a refusée. Elle est mise de côté un moment.")}</p>}
      {(mac || c.lease) && (
        <Button asChild variant="outline" size="sm" className="w-full">
          <Link to={clientPath({ mac, ip: c.ip })}>
            <MonitorSmartphone /> {t("Fiche du client")}
          </Link>
        </Button>
      )}
    </div>
  )
}
