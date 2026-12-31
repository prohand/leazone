import * as React from "react"
import { Link, useNavigate, useSearchParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { BookmarkPlus, Download, History, MonitorSmartphone, MoreHorizontal, Power, SearchCode, Unplug } from "lucide-react"
import { DeviceIcon } from "@/components/device-icon"
import { toast } from "sonner"
import { api } from "@/api/client"
import { leasesQuery, newDevicesQuery, qk, scopesQuery, type LeaseFilters } from "@/api/queries"
import type { Lease, LeaseState } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { DataTable, SortHeader, type ColumnDef } from "@/components/data-table"
import { LeaseStateBadge, LeaseTimeBar } from "@/components/dhcp"
import { PageHeader } from "@/components/page-header"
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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useDebounced } from "@/hooks/use-debounced"
import { useClusterView, usePermissions } from "@/hooks/use-cluster"
import { clientPath } from "@/lib/clients"
import { downloadCsv, fileDate } from "@/lib/csv"
import { ipToInt, leaseMatches, leaseSearch, leaseStateLabel, leaseStates, vlanLabel } from "@/lib/dhcp"
import { formatDateTime, formatRelative, formatRelativeShort, LOCALE } from "@/lib/format"
import { cn } from "@/lib/utils"
import { useWake } from "@/pages/clients/wake-button"
import { t } from "@/lib/i18n"
import { FamilyTabs, Leases6Page } from "./leases6"

const leaseKey = (l: Lease) => `${l.scopeId}/${l.ip}`

/** VLAN name, left out when it repeats the scope name ("IOT2 / VLAN 20 · IOT2"). */
function vlanNameIfNew(names: Map<number, string>, id?: number | null, scopeName?: string) {
  const n = id != null ? names.get(id) : undefined
  return n && n.trim().toLowerCase() !== (scopeName ?? "").trim().toLowerCase() ? n : undefined
}
const isLive = (l: Lease) => l.state === "bound" || l.state === "offered"

/** "2026-12-11 08:30:00" in local time: sorts well in a spreadsheet. */
function csvDate(v?: string | null) {
  if (!v) return ""
  const d = new Date(v)
  if (Number.isNaN(d.getTime())) return ""
  const p = (n: number) => String(n).padStart(2, "0")
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

function exportLeases(items: Lease[], inCluster: boolean) {
  const header = ["IP", "MAC", t("Identifiant client"), t("Nom d'hôte"), t("Nom DNS"), t("Appareil"), t("État"), t("Étendue"), "VLAN", t("Début"), t("Fin"), t("Réservé"), t("Relais"), "Circuit-id", "Remote-id"]
  if (inCluster) header.push(t("Nœud"))
  const rows = [...items]
    .sort((a, b) => (a.scopeName ?? "").localeCompare(b.scopeName ?? "") || (ipToInt(a.ip ?? "") ?? 0) - (ipToInt(b.ip ?? "") ?? 0))
    .map((l) => {
      const r = [
        l.ip,
        l.mac,
        l.clientId,
        l.hostname,
        l.dnsName?.replace(/\.$/, ""),
        l.deviceName,
        leaseStateLabel[l.state ?? "bound"],
        l.scopeName,
        l.vlanId ?? "",
        csvDate(l.starts),
        csvDate(l.ends),
        l.reserved ? t("oui") : t("non"),
        l.giaddr,
        l.circuitId,
        l.remoteId,
      ]
      if (inCluster) r.push(l.servedBy)
      return r
    })
  downloadCsv(`leazone-baux-${fileDate()}.csv`, header, rows)
}

function Option82({ l }: { l: Lease }) {
  if (!l.circuitId && !l.remoteId) return null
  const text = [l.circuitId && `circuit ${l.circuitId}`, l.remoteId && `remote ${l.remoteId}`].filter(Boolean).join(" · ")
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span tabIndex={0} className="block max-w-48 cursor-help truncate font-mono text-xs text-muted-foreground">
          {text}
        </span>
      </TooltipTrigger>
      <TooltipContent className="max-w-xs">
        <p className="font-medium">{t("Option 82 (infos du relais)")}</p>
        {l.circuitId && <p className="font-mono">{t("circuit-id : {v}", { v: l.circuitId })}</p>}
        {l.remoteId && <p className="font-mono">{t("remote-id : {v}", { v: l.remoteId })}</p>}
      </TooltipContent>
    </Tooltip>
  )
}

/** Leases, IPv4 or IPv6 (?v=6). */
export default function LeasesPage() {
  const [params] = useSearchParams()
  return params.get("v") === "6" ? <Leases6Page /> : <Leases4Page />
}

function Leases4Page() {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const perms = usePermissions()
  // In a cluster, each lease shows the node that gave it (useful in 50/50 mode).
  const inCluster = !!useClusterView().data?.enabled
  // Releasing a lease is local to this node; turning it into a reservation changes the config.
  const canWrite = perms.can("leases.release")
  const canReserve = perms.can("leases.write")
  const [params, setParams] = useSearchParams()
  const tableRef = React.useRef<HTMLDivElement>(null)

  const scope = params.get("scope") ?? ""
  const vlanParam = Number(params.get("vlan"))
  const vlan = Number.isInteger(vlanParam) && vlanParam > 0 ? vlanParam : undefined
  const stateParam = params.get("state") as LeaseState | null
  const state = stateParam && leaseStates.includes(stateParam) ? stateParam : undefined
  const showOld = params.get("all") === "1"
  // Search text lives in local state (typing stays smooth) and is mirrored in the URL.
  const [q, setQ] = React.useState(() => params.get("q") ?? "")
  const debouncedQ = useDebounced(q, 300)

  const setParam = (key: string, value: string | undefined) =>
    setParams(
      (p) => {
        const n = new URLSearchParams(p)
        n.delete("search")
        if (value) n.set(key, value)
        else n.delete(key)
        return n
      },
      { replace: true },
    )

  React.useEffect(() => {
    if ((params.get("q") ?? "") !== debouncedQ) setParam("q", debouncedQ || undefined)
  }, [debouncedQ])

  // The URL can change while the page is shown (⌘K, links): follow ?q= when it differs from what was typed.
  const urlQ = params.get("q") ?? ""
  React.useEffect(() => {
    if (urlQ !== debouncedQ) setQ(urlQ)
    // Only when the URL changes: our own debounced writes match debouncedQ and are ignored.
  }, [urlQ])

  // ⌘K "Rechercher un bail" lands here with ?search=1 (even when already on the page):
  // focus the search box, then drop the parameter so the next ?search=1 is seen again.
  const wantFocus = params.get("search") === "1"
  React.useEffect(() => {
    if (!wantFocus) return
    const id = requestAnimationFrame(() => {
      tableRef.current?.querySelector<HTMLInputElement>("[data-table-search]")?.focus()
      // Last: dropping the parameter runs the cleanup below.
      setParam("search", undefined)
    })
    return () => cancelAnimationFrame(id)
  }, [wantFocus])

  // Released and expired leases are only returned with all=true.
  const filters: LeaseFilters = {
    scope: scope || undefined,
    vlan,
    state,
    all: showOld || state === "released" || state === "expired",
  }
  const list = useQuery(leasesQuery(filters))
  const scopes = useQuery(scopesQuery)
  const recent = useQuery(newDevicesQuery(1))
  const newMacs = React.useMemo(() => new Map((recent.data?.items ?? []).map((d) => [d.mac, d.firstSeen])), [recent.data])

  const [releasing, setReleasing] = React.useState<Lease | null>(null)

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: qk.dhcp })
    void qc.invalidateQueries({ queryKey: qk.vlans })
  }
  const release = useMutation({
    mutationFn: (l: Lease) => api.delete("/dhcp/leases/{scope}/{ip}", { params: { scope: l.scopeId ?? "", ip: l.ip ?? "" } }),
    onSuccess: (_, l) => {
      toast.success(t("Bail {ip} libéré.", { ip: l.ip ?? "" }), { description: t("Le client redemandera une adresse à son prochain renouvellement.") })
      refresh()
    },
  })
  const reserve = useMutation({
    mutationFn: (l: Lease) =>
      api.post("/dhcp/leases/{scope}/{ip}/reserve", { params: { scope: l.scopeId ?? "", ip: l.ip ?? "" } }),
    onSuccess: (r, l) => {
      toast.success(t("{ip} est maintenant réservée", { ip: l.ip ?? "" }), {
        description: r.hostname ? t("Pour {c} ({h}).", { c: r.mac || r.clientId || l.mac || "", h: r.hostname }) : t("Pour {c}.", { c: r.mac || r.clientId || l.mac || "" }),
        action: {
          label: t("Voir"),
          onClick: () => navigate(`/dhcp/reservations?scope=${encodeURIComponent(l.scopeId ?? "")}`),
        },
      })
      refresh()
    },
  })
  const reserveMutate = reserve.mutate
  const wakeMutate = useWake().mutate

  const scopeItems = scopes.data?.items ?? []
  const vlanNames = React.useMemo(() => {
    const m = new Map<number, string>()
    for (const s of scopeItems) if (s.vlanId != null) m.set(s.vlanId, s.vlanName ?? "")
    return m
  }, [scopeItems])
  const vlanOptions = React.useMemo(() => [...vlanNames.entries()].sort((a, b) => a[0] - b[0]), [vlanNames])

  const columns = React.useMemo<ColumnDef<Lease>[]>(
    () => [
      {
        accessorKey: "ip",
        header: ({ column }) => <SortHeader column={column} title="IP" />,
        sortFn: (a, b) => (ipToInt(a.original.ip ?? "") ?? 0) - (ipToInt(b.original.ip ?? "") ?? 0),
        cell: ({ row }) => (
          <div>
            <div className="flex flex-wrap items-center gap-x-1.5">
              <Link to={clientPath(row.original)} className="font-mono text-sm hover:underline" title={t("Fiche du client")}>
                {row.original.ip}
              </Link>
              {row.original.reserved && (
                <Badge variant="outline" className="border-brand/40 text-brand">
                  {t("réservé")}
                </Badge>
              )}
              {!row.original.reserved && row.original.mac && newMacs.has(row.original.mac.toLowerCase()) && (
                <Badge
                  variant="outline"
                  className="border-warning/50 text-warning"
                  title={t("Appareil vu pour la première fois {t}", { t: formatRelative(newMacs.get(row.original.mac.toLowerCase())) })}
                  data-testid="new-device"
                >
                  {t("nouveau")}
                </Badge>
              )}
            </div>
            {/* Narrow screens: the name and MAC columns are hidden, they go here. */}
            {(row.original.deviceName || row.original.hostname) && (
              <span className="block max-w-44 truncate text-sm @md:hidden">{row.original.deviceName || row.original.hostname}</span>
            )}
            {row.original.mac && <span className="block font-mono text-xs text-muted-foreground @lg:hidden">{row.original.mac}</span>}
          </div>
        ),
      },
      {
        id: "mac",
        accessorFn: leaseSearch.mac,
        header: "MAC",
        enableSorting: false,
        meta: { className: "hidden @lg:table-cell" },
        cell: ({ row }) => (
          <div>
            <span className="font-mono text-xs">{row.original.mac || "—"}</span>
            {row.original.clientId && (
              <span className="block max-w-36 truncate font-mono text-xs text-muted-foreground" title={t("Identifiant client : {c}", { c: row.original.clientId })}>
                id {row.original.clientId}
              </span>
            )}
          </div>
        ),
      },
      {
        id: "hostname",
        // The DNS name is shown (and searched) under the host name: one column less.
        accessorFn: leaseSearch.hostname,
        header: ({ column }) => <SortHeader column={column} title={t("Nom d'hôte")} />,
        meta: { className: "hidden @md:table-cell" },
        cell: ({ row }) => {
          // The name given by a user wins over the one sent by the device.
          const { hostname, dnsName, deviceName } = row.original
          const dns = dnsName?.replace(/\.$/, "")
          return (
            <div className="max-w-44">
              {deviceName || hostname ? (
                <span className="flex items-center gap-1.5" title={deviceName ? [deviceName, hostname].filter(Boolean).join(" · ") : hostname}>
                  <DeviceIcon names={[deviceName, hostname]} />
                  <span className="truncate">{deviceName || hostname}</span>
                </span>
              ) : (
                <span className="text-muted-foreground">—</span>
              )}
              {dns && (
                <span className="block truncate font-mono text-xs text-muted-foreground" title={t("Nom DNS : {n}", { n: dns })}>
                  {dns}
                </span>
              )}
            </div>
          )
        },
      },
      {
        id: "state",
        accessorFn: leaseSearch.state,
        header: ({ column }) => <SortHeader column={column} title={t("État")} />,
        cell: ({ row }) => <LeaseStateBadge state={row.original.state} />,
      },
      {
        id: "scope",
        accessorFn: leaseSearch.scope,
        header: ({ column }) => <SortHeader column={column} title={t("Étendue")} />,
        meta: { className: "hidden @3xl:table-cell" },
        cell: ({ row }) => (
          <div className="text-sm">
            <span>{row.original.scopeName || "—"}</span>
            <span className="block text-xs text-muted-foreground">
              {vlanLabel(row.original.vlanId, vlanNameIfNew(vlanNames, row.original.vlanId, row.original.scopeName))}
            </span>
          </div>
        ),
      },
      {
        id: "ends",
        accessorFn: (l) => (l.ends ? new Date(l.ends).getTime() : 0),
        header: ({ column }) => <SortHeader column={column} title={t("Expire")} />,
        enableGlobalFilter: false,
        meta: { className: "hidden @2xl:table-cell" },
        cell: ({ row }) => {
          const l = row.original
          return (
            <span
              className={cn("text-sm whitespace-nowrap", !isLive(l) && "text-muted-foreground")}
              title={t("Début : {s}\nFin : {e}", { s: formatDateTime(l.starts), e: formatDateTime(l.ends) })}
            >
              {formatRelativeShort(l.ends)}
              {isLive(l) && <LeaseTimeBar starts={l.starts} ends={l.ends} />}
            </span>
          )
        },
      },
      ...(inCluster
        ? [
            {
              id: "servedBy",
              accessorFn: (l) => l.servedBy ?? "",
              header: ({ column }) => <SortHeader column={column} title={t("Nœud")} />,
              meta: { className: "hidden @5xl:table-cell" },
              cell: ({ row }) =>
                row.original.servedBy ? (
                  <span className="text-sm whitespace-nowrap" title={t("Dernier nœud qui a donné ou renouvelé ce bail")}>
                    {row.original.servedBy}
                  </span>
                ) : (
                  <span className="text-muted-foreground">—</span>
                ),
            } satisfies ColumnDef<Lease>,
          ]
        : []),
      {
        id: "relay",
        accessorFn: leaseSearch.relay,
        header: t("Relais"),
        enableSorting: false,
        meta: { className: "hidden @4xl:table-cell" },
        cell: ({ row }) => (
          <div>
            {row.original.giaddr ? (
              <span className="font-mono text-xs">{row.original.giaddr}</span>
            ) : (
              <span className="text-xs text-muted-foreground">{t("direct")}</span>
            )}
            <Option82 l={row.original} />
          </div>
        ),
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("Actions")}</span>,
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => {
          const l = row.original
          // Without a MAC (e.g. a conflict marker) the server cannot turn the lease into a reservation.
          const reservable = !l.reserved && canReserve && !!l.mac
          const releasable = canWrite && isLive(l)
          return (
            <div className="flex justify-end">
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="ghost" size="icon-sm" aria-label={t("Actions pour {ip}", { ip: l.ip ?? "" })}>
                    <MoreHorizontal />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-60">
                  <DropdownMenuLabel className="font-mono">{l.ip}</DropdownMenuLabel>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem onSelect={() => navigate(clientPath(l))}>
                    <MonitorSmartphone /> {t("Fiche du client")}
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => navigate(`/logs?tab=dns&client=${encodeURIComponent(l.ip ?? "")}`)}>
                    <SearchCode /> {t("Requêtes DNS de ce client")}
                  </DropdownMenuItem>
                  {l.mac && (
                    <DropdownMenuItem onSelect={() => navigate(`/logs?tab=dhcp&q=${encodeURIComponent(l.mac ?? "")}`)}>
                      <History /> {t("Historique DHCP")}
                    </DropdownMenuItem>
                  )}
                  {l.mac && canWrite && (
                    <DropdownMenuItem onSelect={() => wakeMutate({ mac: l.mac ?? "", scopeId: l.scopeId })}>
                      <Power /> {t("Réveiller (Wake-on-LAN)")}
                    </DropdownMenuItem>
                  )}
                  {(reservable || releasable) && <DropdownMenuSeparator />}
                  {reservable && (
                    <DropdownMenuItem onSelect={() => reserveMutate(l)}>
                      <BookmarkPlus /> {t("Convertir en réservation")}
                    </DropdownMenuItem>
                  )}
                  {releasable && (
                    <DropdownMenuItem variant="destructive" onSelect={() => setReleasing(l)}>
                      <Unplug /> {t("Libérer")}
                    </DropdownMenuItem>
                  )}
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
          )
        },
      },
    ],
    [canWrite, canReserve, reserveMutate, wakeMutate, vlanNames, newMacs, inCluster, navigate],
  )

  const updated = list.dataUpdatedAt ? new Date(list.dataUpdatedAt).toLocaleTimeString(LOCALE) : ""

  return (
    <>
      <PageHeader
        title={t("Baux")}
        description={t("Adresses données aux clients, en temps réel.")}
        actions={
          <div className="flex flex-wrap items-center gap-3">
            <span className="inline-flex items-center gap-2 text-xs text-muted-foreground" title={updated ? t("Mis à jour à {t}", { t: updated }) : undefined}>
              <span className="relative flex size-2">
                <span
                  className={cn(
                    "absolute inline-flex size-full rounded-full opacity-75 motion-safe:animate-ping",
                    list.isError ? "bg-destructive" : "bg-success",
                  )}
                />
                <span className={cn("relative inline-flex size-2 rounded-full", list.isError ? "bg-destructive" : "bg-success")} />
              </span>
              {list.isError ? t("Mise à jour en échec") : t("Temps réel · toutes les 5 s")}
            </span>
            <Button
              variant="outline"
              size="sm"
              disabled={!list.data}
              onClick={() => exportLeases((list.data?.items ?? []).filter((l) => leaseMatches(l, q, inCluster)), inCluster)}
            >
              <Download /> {t("Exporter CSV")}
            </Button>
          </div>
        }
      />
      <FamilyTabs v6={false} />
      {/* Container queries: secondary columns appear when the table has room (no sideways scroll on phones). */}
      <div ref={tableRef} className="@container">
        <DataTable
          columns={columns}
          data={list.data?.items}
          loading={list.isPending}
          error={list.error}
          onRetry={() => void list.refetch()}
          retrying={list.isFetching}
          getRowId={leaseKey}
          search={q}
          onSearchChange={setQ}
          searchPlaceholder={inCluster ? t("IP, MAC, nom, nœud, circuit-id…") : t("IP, MAC, nom, circuit-id…")}
          initialSorting={[{ id: "ip", desc: false }]}
          empty={
            scopes.data && scopeItems.length === 0 ? t("Aucune étendue : créez-en une pour distribuer des adresses.") : t("Aucun bail pour ces filtres.")
          }
          activeFilters={[scope, vlan, state, showOld].filter(Boolean).length}
          filters={
            <>
              <Select value={scope || "all"} onValueChange={(v) => setParam("scope", v === "all" ? undefined : v)}>
                <SelectTrigger className="w-48" aria-label={t("Filtrer par étendue")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("Toutes les étendues")}</SelectItem>
                  {scope && !scopeItems.some((s) => s.id === scope) && <SelectItem value={scope}>{t("Étendue {s}", { s: scope })}</SelectItem>}
                  {scopeItems.map((s) => (
                    <SelectItem key={s.id} value={s.id ?? ""}>
                      {s.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select value={vlan ? String(vlan) : "all"} onValueChange={(v) => setParam("vlan", v === "all" ? undefined : v)}>
                <SelectTrigger className="w-40" aria-label={t("Filtrer par VLAN")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("Tous les VLAN")}</SelectItem>
                  {vlan && !vlanOptions.some(([id]) => id === vlan) && <SelectItem value={String(vlan)}>{vlanLabel(vlan)}</SelectItem>}
                  {vlanOptions.map(([id, name]) => (
                    <SelectItem key={id} value={String(id)}>
                      {vlanLabel(id, name)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select value={state ?? "all"} onValueChange={(v) => setParam("state", v === "all" ? undefined : v)}>
                <SelectTrigger className="w-36" aria-label={t("Filtrer par état")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("Tous les états")}</SelectItem>
                  {leaseStates.map((s) => (
                    <SelectItem key={s} value={s}>
                      {leaseStateLabel[s]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <label className="flex items-center gap-2 text-sm whitespace-nowrap">
                <Switch checked={showOld} onCheckedChange={(v) => setParam("all", v ? "1" : undefined)} aria-label={t("Afficher les anciens baux")} />
                {t("Anciens baux")}
              </label>
            </>
          }
        />
      </div>
      {showOld && <p className="mt-2 text-xs text-muted-foreground">{t("Les baux libérés ou expirés restent visibles 24 h.")}</p>}
      {releasing && (
        <ConfirmDialog
          open={!!releasing}
          onOpenChange={(o) => !o && setReleasing(null)}
          title={t("Libérer {ip} ?", { ip: releasing.ip ?? "" })}
          description={
            <>
              {t("{n} perd cette adresse : à son prochain renouvellement, il reçoit un refus et redemande une adresse.", {
                n: releasing.deviceName || releasing.hostname || releasing.mac || "",
              })}
              {releasing.reserved && t(" La réservation reste en place.")}
            </>
          }
          confirmLabel={t("Libérer")}
          destructive
          onConfirm={() => release.mutateAsync(releasing)}
        />
      )}
    </>
  )
}
