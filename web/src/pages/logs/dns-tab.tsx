import * as React from "react"
import { Link } from "react-router"
import { keepPreviousData, useInfiniteQuery, useQuery, useQueryClient, type InfiniteData } from "@tanstack/react-query"
import { Ban, CircleCheck, Filter, MonitorSmartphone, MoreHorizontal, Radio, TextSearch } from "lucide-react"
import { api, type ApiResponse } from "@/api/client"
import { logSettingsQuery, qk } from "@/api/queries"
import type { DnsLogEntry } from "@/api/types"
import { SiteLogo } from "@/components/site-logo"
import { Filters } from "@/components/filters"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { TableError } from "@/components/data-table"
import { LoadError } from "@/components/form-field"
import { HelpTip } from "@/components/help-tip"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Label } from "@/components/ui/label"
import { Skeleton } from "@/components/ui/skeleton"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { usePermissions } from "@/hooks/use-cluster"
import { cleanDomain, useAddRule } from "@/lib/blocking"
import { clientPath } from "@/lib/clients"
import { dnsSourceClass, dnsSourceLabel, dnsSources, periodRange, queryTypes, rcodeClass, rcodes } from "@/lib/logs"
import { useModules } from "@/lib/modules"
import { isIPOrCidr } from "@/lib/net"
import { cn } from "@/lib/utils"
import { csvTime, ExportButton, LoadMore, PeriodFilter, TimeCell, UrlSelect, UrlTextFilter, useLogParams, usePeriod } from "./shared"
import { LOCALE } from "@/lib/format"
import { t, tr } from "@/lib/i18n"

type Page = ApiResponse<"/logs/dns", "get">
const COLS = 9

export function DnsTab() {
  const qc = useQueryClient()
  const [params, setParam] = useLogParams()
  const { period, from, to } = usePeriod(params)
  const live = params.get("live") === "1"
  const filters = {
    q: params.get("q") ?? "",
    client: params.get("client") ?? "",
    type: params.get("type") ?? "",
    rcode: params.get("rcode") ?? "",
    source: params.get("source") ?? "",
    cname: params.get("cname") === "1",
    period,
    from: period === "custom" ? from : "",
    to: period === "custom" ? to : "",
  }
  const key = qk.dnsLogs(filters)
  // Checked here too: the server refuses it (422), and the filter box says why.
  const clientOk = !filters.client || isIPOrCidr(filters.client)

  const read = (before: number | undefined, limit: number, signal?: AbortSignal) =>
    api.get("/logs/dns", {
      query: {
        q: filters.q || undefined,
        client: filters.client || undefined,
        type: filters.type || undefined,
        rcode: filters.rcode || undefined,
        source: (filters.source || undefined) as DnsLogEntry["source"],
        cname: filters.cname || undefined,
        ...periodRange(period, from, to),
        before,
        limit,
      },
      signal,
    })
  const logs = useInfiniteQuery({
    queryKey: key,
    queryFn: ({ pageParam, signal }) => read(pageParam, 100, signal),
    initialPageParam: undefined as number | undefined,
    getNextPageParam: (last) => last.nextCursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled: clientOk,
    // "Suivre en direct": the first page again every 2 s.
    refetchInterval: live ? 2_000 : false,
  })

  // Following live keeps only the first page (refetching older pages is useless).
  React.useEffect(() => {
    if (!live) return
    qc.setQueryData<InfiniteData<Page, number | undefined>>(key, (d) =>
      d && d.pages.length > 1 ? { pages: d.pages.slice(0, 1), pageParams: d.pageParams.slice(0, 1) } : d,
    )
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live, JSON.stringify(filters)])

  const settings = useQuery(logSettingsQuery)
  const rows = logs.data?.pages.flatMap((p) => p.items ?? []) ?? []
  const loadMore = () => {
    if (!clientOk || logs.isFetchingNextPage || !logs.hasNextPage) return
    if (live) setParam({ live: undefined })
    void logs.fetchNextPage()
  }
  const filtered = Object.entries(filters).some(([k, v]) => v && k !== "period") || period !== "1h"

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <UrlTextFilter name="q" params={params} setParam={setParam} placeholder={t("Nom (ex. : google)")} label={t("Filtrer par nom")} className="min-w-32 flex-1 sm:w-56 sm:flex-none" mono />
        <Filters active={[filters.client, filters.type, filters.rcode, filters.source, filters.cname, period !== "1h"].filter(Boolean).length}>
          <UrlTextFilter
            name="client"
            params={params}
            setParam={setParam}
            placeholder={t("Client (IP ou réseau)")}
            label={t("Filtrer par client")}
            className="col-span-2 sm:w-60"
            mono
            validate={validClient}
          />
          <UrlSelect name="type" params={params} setParam={setParam} label={t("Type demandé")} allLabel={t("Tous types demandés")} options={queryTypes.map((t) => ({ value: t, label: t }))} />
          <UrlSelect
            name="rcode"
            params={params}
            setParam={setParam}
            label={t("Réponse")}
            allLabel={t("Toutes réponses")}
            options={rcodes.map((r) => ({ value: r, label: r }))}
          />
          <UrlSelect
            name="source"
            params={params}
            setParam={setParam}
            label={t("Source")}
            allLabel={t("Toutes sources")}
            options={dnsSources.map((s) => ({ value: s, label: dnsSourceLabel[s] }))}
          />
          <PeriodFilter params={params} setParam={setParam} />
          <div className="col-span-2 flex items-center gap-2">
            <Switch id="dns-cname" checked={filters.cname} onCheckedChange={(v) => setParam({ cname: v ? "1" : undefined })} />
            <Label htmlFor="dns-cname" className="font-normal whitespace-nowrap">
              {t("Alias (CNAME)")}
            </Label>
            <HelpTip label={t("Aide : filtre Alias (CNAME)")}>{cnameHelp}</HelpTip>
          </div>
        </Filters>
        <div className="order-last flex w-full items-center gap-2 sm:order-none sm:ml-auto sm:w-auto">
          <Switch id="dns-live" checked={live} onCheckedChange={(v) => setParam({ live: v ? "1" : undefined })} />
          <Label htmlFor="dns-live" className="font-normal whitespace-nowrap">
            {t("Suivre en direct")}
          </Label>
          {live && <Radio className="size-4 animate-pulse text-success motion-reduce:animate-none" aria-hidden />}
          <div className="ml-auto sm:ml-2">
            <ExportButton
              name="leazone-journal-dns"
              header={[tr("Heure", "Time"), t("Client"), t("Nom du client"), t("Nom"), t("Type demandé"), t("Réponse"), t("Source"), t("Latence (ms)"), t("Première réponse")]}
              read={read}
              row={(e) => [csvTime(e.time), e.client, e.clientName, e.name, e.type, e.rcode, e.source && (dnsSourceLabel[e.source] ?? e.source), e.latencyMs, e.answer]}
              disabled={!clientOk || rows.length === 0}
            />
          </div>
        </div>
      </div>

      {settings.data && settings.data.dnsQueries === false && (
        <p className="rounded-md border border-warning/50 bg-warning/10 px-3 py-2 text-sm" data-testid="dns-log-off">
          {t("Le journal des requêtes DNS est désactivé : rien de nouveau n'est enregistré (voir « Conservation »).")}
        </p>
      )}

      {/* The rows shown are then old ones: following live would look like a quiet network. */}
      {logs.isRefetchError && rows.length > 0 && (
        <LoadError error={logs.error} onRetry={() => void logs.refetch()} retrying={logs.isFetching} />
      )}

      <div className={cn("rounded-lg border transition-opacity", logs.isPlaceholderData && "opacity-60")} data-testid="dns-log">
        <Table stacked>
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead>{tr("Heure", "Time")}</TableHead>
              <TableHead>{t("Client")}</TableHead>
              <TableHead>{t("Nom")}</TableHead>
              <TableHead>
                <span className="inline-flex items-center gap-1">
                  {t("Type demandé")} <HelpTip label={t("Aide : type demandé")}>{typeHelp}</HelpTip>
                </span>
              </TableHead>
              <TableHead>{t("Réponse")}</TableHead>
              <TableHead>{t("Source")}</TableHead>
              <TableHead className="text-right">{t("Latence")}</TableHead>
              <TableHead>
                <span className="inline-flex items-center gap-1">
                  {t("Première réponse")} <HelpTip label={t("Aide : première réponse")}>{answerHelp}</HelpTip>
                </span>
              </TableHead>
              <TableHead>
                <span className="sr-only">{t("Actions")}</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {!clientOk ? (
              <TableRow className="hover:bg-transparent">
                <TableCell colSpan={COLS} className="h-24 text-center text-muted-foreground">
                  {t("Filtre client non valide : corrigez-le ou effacez-le.")}
                </TableCell>
              </TableRow>
            ) : logs.isPending ? (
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
                  {filtered ? t("Aucune requête pour ces filtres.") : t("Aucune requête pour l'instant.")}
                </TableCell>
              </TableRow>
            ) : (
              rows.map((e) => <DnsRow key={e.id} e={e} onFilter={setParam} />)
            )}
          </TableBody>
        </Table>
      </div>

      <LoadMore hasMore={clientOk && !!logs.hasNextPage} loading={logs.isFetchingNextPage} onLoad={loadMore} auto={!live} count={rows.length} error={logs.isFetchNextPageError && logs.error} />
    </div>
  )
}

const typeHelp = (
  <>
    {t("Le type que le client a demandé (A, AAAA, HTTPS…), pas celui de la réponse. Un navigateur demande souvent A, AAAA et HTTPS pour chaque site.")}
  </>
)
const answerHelp = (
  <>
    {t("Le premier enregistrement renvoyé. Son type est écrit devant quand il diffère du type demandé : « CNAME … » veut dire que le nom est un alias vers un autre nom.")}
  </>
)
const cnameHelp = (
  <>
    {t("Montre les requêtes dont la réponse commence par un alias (CNAME), quel que soit le type demandé. Les clients demandent rarement un CNAME eux-mêmes : le filtre « Type demandé » sur CNAME est donc presque toujours vide.")}
  </>
)

const validClient = (v: string) =>
  isIPOrCidr(v) ? null : t("Adresse IP ou réseau non valide (ex. : 192.168.1.10 ou 192.168.1.0/24).")

function DnsRow({ e, onFilter }: { e: DnsLogEntry; onFilter: (p: Record<string, string | undefined>) => void }) {
  const perms = usePermissions()
  const modules = useModules()
  const addRule = useAddRule()
  const [confirm, setConfirm] = React.useState<"deny" | "allow" | null>(null)
  // Single-label names ("com.", "lan.") are never offered: that would block (or allow) a whole TLD.
  const domain = cleanDomain(e.name ?? "", { multiLabel: true })
  const canRule = modules.blocking && perms.can("config.write") && !!domain
  const canBlock = canRule && e.source !== "blocked"
  const canAllow = canRule && e.source === "blocked"
  return (
    <TableRow data-testid="dns-row">
      <TableCell label={tr("Heure", "Time")} className="text-xs">
        <TimeCell value={e.time} />
      </TableCell>
      <TableCell label={t("Client")} className="text-xs whitespace-nowrap">
        {e.client ? (
          <Link to={clientPath({ ip: e.client })} className="font-mono hover:underline" title={t("Fiche du client")}>
            {e.client}
          </Link>
        ) : (
          <span className="font-mono">—</span>
        )}
        {e.clientName && (
          <span className="block max-w-40 truncate text-muted-foreground" title={e.clientName} data-testid="dns-client-name">
            {e.clientName}
          </span>
        )}
      </TableCell>
      <TableCell label={t("Nom")} className="max-w-72 truncate font-mono text-xs" title={e.name}>
        <SiteLogo domain={e.name} className="mr-2 inline-flex align-middle max-sm:mr-0" />
        {e.name}
      </TableCell>
      <TableCell label={t("Type")} className="text-xs">{e.type}</TableCell>
      <TableCell label={t("Réponse")}>
        {e.rcode && (
          <Badge variant="outline" className={cn("font-mono text-[11px]", rcodeClass(e.rcode))}>
            {e.rcode}
          </Badge>
        )}
      </TableCell>
      <TableCell label={t("Source")}>
        {e.source && (
          <Badge variant="outline" className={dnsSourceClass[e.source]}>
            {dnsSourceLabel[e.source] ?? e.source}
          </Badge>
        )}
      </TableCell>
      <TableCell label={t("Latence")} className="text-right text-xs whitespace-nowrap tabular-nums">
        {typeof e.latencyMs === "number" ? `${e.latencyMs.toLocaleString(LOCALE, { maximumFractionDigits: e.latencyMs < 10 ? 1 : 0 })} ms` : "—"}
      </TableCell>
      <TableCell label={t("1re réponse")} data-empty={e.answer ? undefined : ""} className="max-w-56 truncate font-mono text-xs text-muted-foreground" title={e.answer}>
        {e.answer || "—"}
      </TableCell>
      <TableCell label={t("Actions")} className="text-right">
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon-sm" aria-label={t("Actions pour {ip}", { ip: e.name ?? "" })}>
              <MoreHorizontal />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-60">
            <DropdownMenuLabel className="truncate font-mono text-xs">{e.name}</DropdownMenuLabel>
            <DropdownMenuSeparator />
            <DropdownMenuItem onSelect={() => onFilter({ client: e.client })} disabled={!e.client}>
              <Filter /> {t("Filtrer sur ce client")}
            </DropdownMenuItem>
            {e.client && (
              <DropdownMenuItem asChild>
                <Link to={clientPath({ ip: e.client })}>
                  <MonitorSmartphone /> {t("Fiche du client")}
                </Link>
              </DropdownMenuItem>
            )}
            <DropdownMenuItem onSelect={() => onFilter({ q: (e.name ?? "").replace(/\.$/, "") })}>
              <TextSearch /> {t("Filtrer sur ce nom")}
            </DropdownMenuItem>
            {canBlock && (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuItem variant="destructive" onSelect={() => setConfirm("deny")}>
                  <Ban /> {t("Bloquer ce domaine…")}
                </DropdownMenuItem>
              </>
            )}
            {canAllow && (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuItem onSelect={() => setConfirm("allow")}>
                  <CircleCheck /> {t("Autoriser ce domaine…")}
                </DropdownMenuItem>
              </>
            )}
          </DropdownMenuContent>
        </DropdownMenu>
        {canAllow && confirm === "allow" && (
          <ConfirmDialog
            open
            onOpenChange={(o) => !o && setConfirm(null)}
            title={t("Autoriser {name} ?", { name: domain ?? "" })}
            description={
              tr(
                <>
                  Le domaine <span className="font-mono break-all">{domain}</span> et tous ses sous-domaines (
                  <span className="font-mono break-all">*.{domain}</span>) seront ajoutés à la liste blanche : ils ne seront plus jamais
                  bloqués, même s'ils sont dans une liste. Vous pourrez le retirer dans Blocage › Liste blanche.
                </>,
                <>
                  The domain <span className="font-mono break-all">{domain}</span> and all its subdomains (
                  <span className="font-mono break-all">*.{domain}</span>) will be added to the allow list: they will never be blocked
                  again, even if they are in a blocklist. You can remove it in Blocking › Allow list.
                </>,
              )
            }
            confirmLabel={t("Autoriser")}
            onConfirm={() => addRule.mutateAsync({ domain: domain!, kind: "allow" })}
          />
        )}
        {canBlock && confirm === "deny" && (
          <ConfirmDialog
            open
            onOpenChange={(o) => !o && setConfirm(null)}
            title={t("Bloquer {name} ?", { name: domain ?? "" })}
            description={
              tr(
                <>
                  Le domaine <span className="font-mono break-all">{domain}</span> et tous ses sous-domaines (
                  <span className="font-mono break-all">*.{domain}</span>) seront ajoutés à la liste noire : ils ne seront plus résolus pour
                  tous les clients concernés par le blocage. Vous pourrez le retirer dans Blocage › Liste noire.
                </>,
                <>
                  The domain <span className="font-mono break-all">{domain}</span> and all its subdomains (
                  <span className="font-mono break-all">*.{domain}</span>) will be added to the deny list: they will no longer be resolved
                  for any client that blocking applies to. You can remove it in Blocking › Deny list.
                </>,
              )
            }
            confirmLabel={t("Bloquer")}
            destructive
            onConfirm={() => addRule.mutateAsync({ domain: domain!, kind: "deny" })}
          />
        )}
      </TableCell>
    </TableRow>
  )
}
