import * as React from "react"
import { Link, useNavigate, useSearchParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { BookmarkPlus, History, MonitorSmartphone, MoreHorizontal, SearchCode, Unplug } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { leases6Query, qk, scopes6Query } from "@/api/queries"
import type { Lease6 } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { DataTable, SortHeader, type ColumnDef } from "@/components/data-table"
import { LeaseStateBadge, LeaseTimeBar } from "@/components/dhcp"
import { PageHeader } from "@/components/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { useClusterView, usePermissions } from "@/hooks/use-cluster"
import { clientPath } from "@/lib/clients"
import { formatDateTime, formatRelativeShort } from "@/lib/format"
import { t } from "@/lib/i18n"
import { ipv6Key } from "@/lib/net"
import { cn } from "@/lib/utils"

/** IPv4 / IPv6 tabs of the leases, shown once there is an IPv6 scope. */
export function FamilyTabs({ v6 }: { v6: boolean }) {
  const [, setParams] = useSearchParams()
  const scopes = useQuery(scopes6Query)
  if (!v6 && (scopes.data?.items ?? []).length === 0) return null
  return (
    <Tabs value={v6 ? "6" : "4"} onValueChange={(v) => setParams(v === "6" ? { v: "6" } : {}, { replace: true })} className="mb-4">
      <TabsList>
        <TabsTrigger value="4">IPv4</TabsTrigger>
        <TabsTrigger value="6">IPv6</TabsTrigger>
      </TabsList>
    </Tabs>
  )
}

/** DHCPv6 leases. */
export function Leases6Page() {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const perms = usePermissions()
  const inCluster = !!useClusterView().data?.enabled
  const canRelease = perms.can("leases.release")
  const canReserve = perms.can("leases.write")
  const [params, setParams] = useSearchParams()
  const scope = params.get("scope") ?? ""
  const showOld = params.get("all") === "1"
  const setParam = (key: string, value?: string) =>
    setParams(
      (p) => {
        const n = new URLSearchParams(p)
        if (value) n.set(key, value)
        else n.delete(key)
        return n
      },
      { replace: true },
    )
  const scopes = useQuery(scopes6Query)
  const list = useQuery(leases6Query({ scope: scope || undefined, all: showOld }))
  const [releasing, setReleasing] = React.useState<Lease6 | null>(null)
  const release = useMutation({
    mutationFn: (l: Lease6) => api.delete("/dhcp/v6/leases/{scope}/{ip}", { params: { scope: l.scopeId, ip: l.ip } }),
    onSuccess: (_, l) => {
      toast.success(t("Bail {ip} libéré.", { ip: l.ip }), { description: t("Le client redemandera une adresse à son prochain renouvellement.") })
      void qc.invalidateQueries({ queryKey: qk.dhcp })
    },
  })
  const reserve = useMutation({
    mutationFn: (l: Lease6) => api.post("/dhcp/v6/leases/{scope}/{ip}/reserve", { params: { scope: l.scopeId, ip: l.ip } }),
    onSuccess: (_, l) => {
      toast.success(t("{ip} est maintenant réservée", { ip: l.ip }), {
        action: { label: t("Voir"), onClick: () => navigate("/dhcp/reservations#ipv6") },
      })
      void qc.invalidateQueries({ queryKey: qk.dhcp })
    },
  })
  const reserveMutate = reserve.mutate

  const columns = React.useMemo<ColumnDef<Lease6>[]>(
    () => [
      {
        accessorKey: "ip",
        header: ({ column }) => <SortHeader column={column} title="IP" />,
        sortFn: (a, b) => ipv6Key(a.original.ip).localeCompare(ipv6Key(b.original.ip)),
        cell: ({ row }) => (
          <div>
            <div className="flex flex-wrap items-center gap-1.5">
              <Link to={clientPath(row.original)} className="font-mono text-sm break-all hover:underline" title={t("Fiche du client")}>
                {row.original.ip}
              </Link>
              {row.original.reserved && (
                <Badge variant="outline" className="border-brand/40 text-brand">
                  {t("réservé")}
                </Badge>
              )}
            </div>
            {/* Narrow screens: the name and device columns are hidden. */}
            <span className="block truncate text-xs text-muted-foreground @lg:hidden">
              {row.original.deviceName || row.original.hostname || row.original.mac}
            </span>
          </div>
        ),
      },
      {
        id: "hostname",
        accessorFn: (l) => `${l.deviceName} ${l.hostname} ${l.dnsName ?? ""}`,
        header: ({ column }) => <SortHeader column={column} title={t("Nom d'hôte")} />,
        meta: { className: "hidden @lg:table-cell" },
        cell: ({ row }) => {
          const { deviceName, hostname, dnsName } = row.original
          return (
            <div className="max-w-44">
              <span className="block truncate">{deviceName || hostname || "—"}</span>
              {dnsName && <span className="block truncate font-mono text-xs text-muted-foreground">{dnsName.replace(/\.$/, "")}</span>}
            </div>
          )
        },
      },
      {
        id: "device",
        accessorFn: (l) => `${l.mac} ${l.duid}`,
        header: "MAC / DUID",
        enableSorting: false,
        meta: { className: "hidden @3xl:table-cell" },
        cell: ({ row }) => (
          <div className="font-mono text-xs">
            {row.original.mac && <span className="block">{row.original.mac}</span>}
            <span className="block max-w-48 truncate text-muted-foreground" title={`DUID ${row.original.duid} · IAID ${row.original.iaid}`}>
              {row.original.duid || "—"}
            </span>
          </div>
        ),
      },
      {
        id: "state",
        accessorKey: "state",
        header: ({ column }) => <SortHeader column={column} title={t("État")} />,
        enableGlobalFilter: false,
        cell: ({ row }) => <LeaseStateBadge state={row.original.state} />,
      },
      {
        accessorKey: "scopeName",
        header: ({ column }) => <SortHeader column={column} title={t("Étendue")} />,
        meta: { className: "hidden @4xl:table-cell" },
        cell: ({ row }) => (
          <div className="text-sm">
            {row.original.scopeName}
            {row.original.relay && (
              <span className="block font-mono text-xs text-muted-foreground" title={t("Relais")}>
                {row.original.relay}
              </span>
            )}
          </div>
        ),
      },
      {
        id: "ends",
        accessorFn: (l) => new Date(l.ends).getTime(),
        header: ({ column }) => <SortHeader column={column} title={t("Expire")} />,
        enableGlobalFilter: false,
        meta: { className: "hidden @2xl:table-cell" },
        cell: ({ row }) => (
          <span
            className={cn("text-sm whitespace-nowrap", row.original.state !== "bound" && "text-muted-foreground")}
            title={t("Début : {s}\nFin : {e}", { s: formatDateTime(row.original.starts), e: formatDateTime(row.original.ends) })}
          >
            {formatRelativeShort(row.original.ends)}
            {row.original.state === "bound" && <LeaseTimeBar starts={row.original.starts} ends={row.original.ends} />}
          </span>
        ),
      },
      ...(inCluster
        ? [
            {
              id: "servedBy",
              accessorFn: (l) => l.servedBy ?? "",
              header: ({ column }) => <SortHeader column={column} title={t("Nœud")} />,
              meta: { className: "hidden @5xl:table-cell" },
            } satisfies ColumnDef<Lease6>,
          ]
        : []),
      {
        id: "actions",
        header: () => <span className="sr-only">{t("Actions")}</span>,
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => {
          const l = row.original
          const reservable = !l.reserved && canReserve && !!l.duid
          const releasable = canRelease && l.state === "bound"
          return (
            <div className="flex justify-end">
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="ghost" size="icon-sm" aria-label={t("Actions pour {ip}", { ip: l.ip })}>
                    <MoreHorizontal />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-60">
                  <DropdownMenuItem onSelect={() => navigate(clientPath(l))}>
                    <MonitorSmartphone /> {t("Fiche du client")}
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => navigate(`/logs?tab=dns&client=${encodeURIComponent(l.ip)}`)}>
                    <SearchCode /> {t("Requêtes DNS de ce client")}
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => navigate(`/logs?tab=dhcp&q=${encodeURIComponent(l.ip)}`)}>
                    <History /> {t("Historique DHCP")}
                  </DropdownMenuItem>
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
    [canRelease, canReserve, reserveMutate, inCluster, navigate],
  )
  const scopeItems = scopes.data?.items ?? []

  return (
    <>
      <PageHeader title={t("Baux")} description={t("Adresses données aux clients, en temps réel.")} />
      <FamilyTabs v6 />
      <div className="@container" data-testid="leases6">
        <DataTable
          columns={columns}
          data={list.data?.items}
          loading={list.isPending}
          error={list.error}
          onRetry={() => void list.refetch()}
          retrying={list.isFetching}
          getRowId={(l) => `${l.scopeId}/${l.ip}`}
          searchPlaceholder={t("IP, DUID, MAC, nom…")}
          initialSorting={[{ id: "ip", desc: false }]}
          empty={scopes.data && scopeItems.length === 0 ? t("Aucune étendue IPv6 : créez-en une dans DHCP > Étendues.") : t("Aucun bail pour ces filtres.")}
          activeFilters={[scope, showOld].filter(Boolean).length}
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
                    <SelectItem key={s.id} value={s.id}>
                      {s.name}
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
      {releasing && (
        <ConfirmDialog
          open
          onOpenChange={(o) => !o && setReleasing(null)}
          title={t("Libérer {ip} ?", { ip: releasing.ip })}
          description={t("L'appareil peut garder cette adresse jusqu'à son prochain renouvellement, puis il en redemande une.")}
          confirmLabel={t("Libérer")}
          destructive
          onConfirm={() => release.mutateAsync(releasing)}
        />
      )}
    </>
  )
}
