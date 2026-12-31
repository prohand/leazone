import { Link } from "react-router"
import { keepPreviousData, useInfiniteQuery, useQuery } from "@tanstack/react-query"
import { api } from "@/api/client"
import { logSettingsQuery, qk, scopes6Query, scopesQuery } from "@/api/queries"
import type { DhcpLogEntry } from "@/api/types"
import { Filters } from "@/components/filters"
import { TableError } from "@/components/data-table"
import { Badge } from "@/components/ui/badge"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { dhcpEventClass, dhcpEventLabel, dhcpEventShort, dhcpEvents, leasesLink, periodRange, scopeOptions } from "@/lib/logs"
import { cn } from "@/lib/utils"
import { t, tr } from "@/lib/i18n"
import { serverText } from "@/lib/server-text"
import { csvTime, ExportButton, LoadMore, PeriodFilter, TimeCell, UrlSelect, UrlTextFilter, useLogParams, usePeriod } from "./shared"

const COLS = 8

export function DhcpTab() {
  const [params, setParam] = useLogParams()
  const { period, from, to } = usePeriod(params)
  const filters = {
    q: params.get("q") ?? "",
    event: params.get("event") ?? "",
    scope: params.get("scope") ?? "",
    period,
    from: period === "custom" ? from : "",
    to: period === "custom" ? to : "",
  }
  const scopes = useQuery({ ...scopesQuery, refetchInterval: false })
  const scopes6 = useQuery({ ...scopes6Query, refetchInterval: false })
  const settings = useQuery(logSettingsQuery)

  const read = (before: number | undefined, limit: number, signal?: AbortSignal) =>
    api.get("/logs/dhcp", {
      query: {
        q: filters.q || undefined,
        event: (filters.event || undefined) as DhcpLogEntry["event"],
        scope: filters.scope || undefined,
        ...periodRange(period, from, to),
        before,
        limit,
      },
      signal,
    })
  const logs = useInfiniteQuery({
    queryKey: qk.dhcpLogs(filters),
    queryFn: ({ pageParam, signal }) => read(pageParam, 100, signal),
    initialPageParam: undefined as number | undefined,
    getNextPageParam: (last) => last.nextCursor ?? undefined,
    placeholderData: keepPreviousData,
  })

  const rows = logs.data?.pages.flatMap((p) => p.items ?? []) ?? []
  const filtered = !!(filters.q || filters.event || filters.scope) || period !== "1h"
  const loadMore = () => {
    if (!logs.isFetchingNextPage && logs.hasNextPage) void logs.fetchNextPage()
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <UrlTextFilter name="q" params={params} setParam={setParam} placeholder={t("MAC, IP ou nom")} label={t("Filtrer par MAC, IP ou nom")} className="min-w-32 flex-1 sm:w-60 sm:flex-none" />
        <Filters active={[filters.event, filters.scope, period !== "1h"].filter(Boolean).length}>
          <UrlSelect
            name="event"
            params={params}
            setParam={setParam}
            label={t("Événement")}
            allLabel={t("Tous les événements")}
            className="col-span-2"
            options={dhcpEvents.map((e) => ({ value: e, label: dhcpEventLabel[e] }))}
          />
          <UrlSelect
            name="scope"
            params={params}
            setParam={setParam}
            label={t("Étendue")}
            allLabel={t("Toutes les étendues")}
            className="col-span-2"
            options={scopeOptions(scopes.data?.items, scopes6.data?.items)}
          />
          <PeriodFilter params={params} setParam={setParam} className="col-span-2" />
        </Filters>
        <div className="ml-auto">
          <ExportButton
            name="leazone-journal-dhcp"
            header={[tr("Heure", "Time"), t("Événement"), "MAC", "IP", t("Nom"), t("Étendue"), t("Interface"), t("Relais"), t("Détail")]}
            read={read}
            row={(e) => [csvTime(e.time), e.event && (dhcpEventLabel[e.event] ?? e.event), e.mac, e.ip, e.hostname, e.scopeName || e.scopeId, e.interface, e.relay, serverText(e.detail)]}
            disabled={rows.length === 0}
          />
        </div>
      </div>

      {settings.data && settings.data.dhcpEvents === false && (
        <p className="rounded-md border border-warning/50 bg-warning/10 px-3 py-2 text-sm" data-testid="dhcp-log-off">
          {t("Le journal DHCP est désactivé : rien de nouveau n'est enregistré (voir « Conservation »).")}
        </p>
      )}

      <div className={cn("rounded-lg border transition-opacity", logs.isPlaceholderData && "opacity-60")} data-testid="dhcp-log">
        <Table stacked>
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead>{tr("Heure", "Time")}</TableHead>
              <TableHead>{t("Événement")}</TableHead>
              <TableHead>MAC</TableHead>
              <TableHead>IP</TableHead>
              <TableHead>{t("Nom")}</TableHead>
              <TableHead>{t("Étendue")}</TableHead>
              <TableHead>{t("Interface / relais")}</TableHead>
              <TableHead>{t("Détail")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {logs.isPending ? (
              Array.from({ length: 6 }).map((_, i) => (
                <TableRow key={i}>
                  {Array.from({ length: COLS }).map((__, j) => (
                    <TableCell key={j}>
                      <Skeleton className="h-4 w-full max-w-24" />
                    </TableCell>
                  ))}
                </TableRow>
              ))
            ) : logs.isError && rows.length === 0 ? (
              <TableRow className="hover:bg-transparent">
                <TableCell colSpan={COLS} className="p-0">
                  <TableError error={logs.error} onRetry={() => void logs.refetch()} retrying={logs.isFetching} />
                </TableCell>
              </TableRow>
            ) : rows.length === 0 ? (
              <TableRow className="hover:bg-transparent">
                <TableCell colSpan={COLS} className="h-24 text-center text-muted-foreground">
                  {filtered ? t("Aucun événement pour ces filtres.") : t("Aucun événement DHCP pour l'instant.")}
                </TableCell>
              </TableRow>
            ) : (
              rows.map((e) => <DhcpRow key={e.id} e={e} v6={!!scopes6.data?.items?.some((s) => s.id === e.scopeId)} />)
            )}
          </TableBody>
        </Table>
      </div>

      <LoadMore hasMore={!!logs.hasNextPage} loading={logs.isFetchingNextPage} onLoad={loadMore} auto count={rows.length} error={logs.isFetchNextPageError && logs.error} />
    </div>
  )
}

function DhcpRow({ e, v6 }: { e: DhcpLogEntry; v6: boolean }) {
  return (
    <TableRow data-testid="dhcp-row">
      <TableCell label={tr("Heure", "Time")} className="text-xs">
        <TimeCell value={e.time} />
      </TableCell>
      <TableCell label={t("Événement")}>
        {e.event && (
          <Badge variant="outline" className={dhcpEventClass[e.event]} title={dhcpEventLabel[e.event]}>
            {dhcpEventShort[e.event] ?? e.event}
          </Badge>
        )}
      </TableCell>
      <TableCell label="MAC" className="font-mono text-xs whitespace-nowrap">{e.mac || "—"}</TableCell>
      <TableCell label="IP" data-empty={e.ip ? undefined : ""} className="font-mono text-xs whitespace-nowrap">{e.ip || "—"}</TableCell>
      <TableCell label={t("Nom")} data-empty={e.hostname ? undefined : ""} className="max-w-40 truncate" title={e.hostname}>
        {e.hostname || <span className="text-muted-foreground">—</span>}
      </TableCell>
      <TableCell label={t("Étendue")} data-empty={e.scopeId ? undefined : ""} className="whitespace-nowrap">
        {e.scopeId ? (
          <Link to={leasesLink(e.scopeId, v6 || !!e.ip?.includes(":"))} className="hover:underline">
            {e.scopeName || e.scopeId}
          </Link>
        ) : (
          <span className="text-muted-foreground">—</span>
        )}
      </TableCell>
      <TableCell label={t("Interface")} className="text-xs whitespace-nowrap">
        {e.interface || "—"}
        {e.relay && <span className="ml-1 font-mono text-muted-foreground">via {e.relay}</span>}
      </TableCell>
      <TableCell label={t("Détail")} data-empty={e.detail ? undefined : ""} className="max-w-64 truncate text-xs text-muted-foreground" title={serverText(e.detail)}>
        {serverText(e.detail) || "—"}
      </TableCell>
    </TableRow>
  )
}
