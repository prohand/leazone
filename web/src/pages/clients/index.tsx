import * as React from "react"
import { Link, useNavigate, useParams } from "react-router"
import { useMutation, useQuery, useQueryClient, type UseQueryResult } from "@tanstack/react-query"
import {
  ArrowLeft,
  BookmarkCheck,
  BookmarkPlus,
  CircleHelp,
  Globe,
  History,
  MonitorSmartphone,
  Network,
  Pencil,
  ScrollText,
  SearchCode,
  ShieldBan,
  Timer,
  Unplug,
} from "lucide-react"
import { toast } from "sonner"
import { api, ApiError } from "@/api/client"
import { inventoryDeviceQuery, leases6Query, leasesQuery, logSettingsQuery, qk, reservationsQuery } from "@/api/queries"
import type { DhcpLogEntry, DnsLogEntry, Lease } from "@/api/types"
import { SiteLogo } from "@/components/site-logo"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { CopyButton } from "@/components/copy-button"
import { LeaseStateBadge } from "@/components/dhcp"
import { EmptyState } from "@/components/empty-state"
import { LoadError } from "@/components/form-field"
import { PageHeader } from "@/components/page-header"
import { BlockSpinner } from "@/components/spinner"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { usePermissions } from "@/hooks/use-cluster"
import { clientLeases, clientReservation, parseClientKey, topNames } from "@/lib/clients"
import { vlanLabel } from "@/lib/dhcp"
import { formatDateTime, formatRelativeShort } from "@/lib/format"
import { dhcpEventClass, dhcpEventShort, dnsSourceClass, dnsSourceLabel, fmtInt, logTime, rcodeClass } from "@/lib/logs"
import { useModules } from "@/lib/modules"
import { useCustomTitle } from "@/lib/page-title"
import { cn } from "@/lib/utils"
import { t, tr } from "@/lib/i18n"
import { serverText } from "@/lib/server-text"
import { DeviceDialog, RandomMacBadge, TagList } from "@/pages/devices/device-dialog"
import { WakeButton } from "./wake-button"

const DNS_SAMPLE = 200
const POLL = 15_000

export default function ClientPage() {
  const { id = "" } = useParams()
  const key = parseClientKey(id)
  const qc = useQueryClient()
  const navigate = useNavigate()
  const perms = usePermissions()
  const modules = useModules()

  // `q` keeps the answer small; it also finds parts of a name, so the exact match stays below.
  const q = key.kind === "mac" ? key.mac : key.kind === "ip" ? key.ip : undefined
  const leases = useQuery({ ...leasesQuery({ all: true, q }), enabled: key.kind !== "invalid", refetchInterval: POLL })
  const reservations = useQuery({ ...reservationsQuery(), enabled: key.kind !== "invalid" })
  const logSettings = useQuery(logSettingsQuery)

  const mine = React.useMemo(() => clientLeases(leases.data?.items ?? [], key), [leases.data, JSON.stringify(key)])
  const lease: Lease | undefined = mine[0]
  // DHCPv6 leases: by MAC when it is known, else those of the device that has this
  // address (all the leases are then needed to find its other ones).
  const leases6 = useQuery({
    ...leases6Query({ all: true, q: key.kind === "mac" ? key.mac : undefined }),
    enabled: key.kind !== "invalid",
    refetchInterval: POLL,
  })
  const all6 = leases6.data?.items ?? []
  const byIp6 = key.kind === "ip" ? all6.find((l) => l.ip === key.ip) : undefined
  const mac = key.kind === "mac" ? key.mac : lease?.mac || byIp6?.mac || undefined
  const mine6 = all6
    .filter((l) => (mac && l.mac === mac) || (byIp6 && l.duid === byIp6.duid))
    .sort((a, b) => Number(b.state === "bound") - Number(a.state === "bound") || b.ends.localeCompare(a.ends))
  const lease6 = mine6[0]
  const reservation = clientReservation(reservations.data?.items ?? [], { mac, ip: key.kind === "ip" ? key.ip : lease?.ip, scopeId: lease?.scopeId })
  const ip = key.kind === "ip" ? key.ip : (lease?.ip ?? reservation?.ip ?? lease6?.ip)
  // Name, note and tags given by the users.
  const deviceId = mac ?? ip ?? ""
  const infoQuery = useQuery({ ...inventoryDeviceQuery(deviceId), enabled: !!deviceId && !leases.isPending && !leases6.isPending })
  const info = infoQuery.data
  // Not editable while the saved values are unknown: they would be overwritten.
  const infoKnown = !!info || (infoQuery.error instanceof ApiError && infoQuery.error.status === 404)
  const [editing, setEditing] = React.useState(false)
  const name = info?.name || lease?.hostname || reservation?.hostname || lease?.dnsName?.replace(/\.$/, "") || lease6?.hostname

  useCustomTitle(name || mac || ip)

  // The client's queries are searched by its current IP (the DNS log only knows IPs).
  const dns = useQuery({
    queryKey: [...qk.logs, "client", ip, "dns"],
    queryFn: () => api.get("/logs/dns", { query: { client: ip, limit: DNS_SAMPLE } }),
    enabled: !!ip,
    refetchInterval: 15_000,
  })
  const blocked = useQuery({
    queryKey: [...qk.logs, "client", ip, "blocked"],
    queryFn: () => api.get("/logs/dns", { query: { client: ip, source: "blocked", limit: 100 } }),
    enabled: !!ip && !!modules.blocking,
    refetchInterval: 30_000,
  })
  // First sight of the device (404: never seen with an active lease).
  const device = useQuery({
    queryKey: ["dhcp", "devices", "one", mac],
    queryFn: () => api.get("/dhcp/devices/{mac}", { params: { mac: mac ?? "" } }),
    enabled: !!mac,
    retry: false,
    staleTime: 5 * 60_000,
  })
  const logKey = mac ?? lease6?.ip
  const dhcpLog = useQuery({
    queryKey: [...qk.logs, "client", logKey, "dhcp"],
    queryFn: () => api.get("/logs/dhcp", { query: { q: logKey, limit: 30 } }),
    enabled: !!logKey,
    refetchInterval: 15_000,
  })

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: qk.dhcp })
    void qc.invalidateQueries({ queryKey: qk.vlans })
  }
  const [releasing, setReleasing] = React.useState(false)
  const release = useMutation({
    mutationFn: (l: Lease) => api.delete("/dhcp/leases/{scope}/{ip}", { params: { scope: l.scopeId ?? "", ip: l.ip ?? "" } }),
    onSuccess: (_, l) => {
      toast.success(t("Bail {ip} libéré.", { ip: l.ip ?? "" }))
      refresh()
    },
  })
  const reserve = useMutation({
    mutationFn: (l: Lease) => api.post("/dhcp/leases/{scope}/{ip}/reserve", { params: { scope: l.scopeId ?? "", ip: l.ip ?? "" } }),
    onSuccess: (_, l) => {
      toast.success(t("{ip} est maintenant réservée.", { ip: l.ip ?? "" }))
      refresh()
    },
  })

  if (key.kind === "invalid") {
    return (
      <EmptyState
        icon={CircleHelp}
        title={t("Client inconnu")}
        description={t("L'adresse de cette page n'est ni une adresse MAC ni une IP.")}
        action={
          <Button asChild variant="outline">
            <Link to="/dhcp/leases">{t("Voir les baux")}</Link>
          </Button>
        }
      />
    )
  }
  if (leases.isPending || leases6.isPending || reservations.isPending) return <BlockSpinner />
  // Without these lists the page would say "no lease" or offer a reservation that exists.
  const failed = [leases, leases6, reservations].find((x) => x.isLoadingError)
  if (failed) {
    return (
      <>
        <PageHeader title={name || mac || ip || "Client"} />
        <LoadError error={failed.error} onRetry={() => void failed.refetch()} retrying={failed.isFetching} />
      </>
    )
  }

  const live = lease && (lease.state === "bound" || lease.state === "offered")
  const dnsItems = dns.data?.items ?? []
  const top = topNames(dnsItems.map((e) => e.name?.replace(/\.$/, "")))
  const topBlocked = topNames((blocked.data?.items ?? []).map((e) => e.name?.replace(/\.$/, "")), 8)
  const dnsLogOff = logSettings.data && logSettings.data.dnsQueries === false

  return (
    <>
      <Button asChild variant="ghost" size="sm" className="mb-2 -ml-2 text-muted-foreground">
        <Link to="/dhcp/leases">
          <ArrowLeft /> {t("Baux")}
        </Link>
      </Button>
      <PageHeader
        title={name || mac || ip || "Client"}
        description={
          <span className="flex flex-wrap items-center gap-2">
            {(lease ?? lease6) ? <LeaseStateBadge state={(lease ?? lease6).state} /> : <Badge variant="outline">{t("sans bail")}</Badge>}
            {reservation && (
              <Badge variant="outline" className="border-brand/40 text-brand">
                {t("réservé")}
              </Badge>
            )}
            {info?.randomMac && <RandomMacBadge />}
            {info && <TagList tags={info.tags} />}
            {lease?.scopeName && (
              <span>
                {lease.scopeName} · {vlanLabel(lease.vlanId)}
              </span>
            )}
          </span>
        }
        actions={
          <>
            {mac && <WakeButton mac={mac} scopeId={lease?.scopeId ?? reservation?.scopeId} />}
            {deviceId && perms.can("leases.write") && (
              <Button variant="outline" size="sm" disabled={!infoKnown} onClick={() => setEditing(true)} data-testid="edit-device">
                <Pencil /> {t("Nom et étiquettes")}
              </Button>
            )}
            {lease && !reservation && lease.mac && perms.can("leases.write") && (
              <Button variant="outline" size="sm" disabled={reserve.isPending} onClick={() => reserve.mutate(lease)}>
                <BookmarkPlus /> {t("Réserver cette IP")}
              </Button>
            )}
            {reservation && (
              <Button variant="outline" size="sm" onClick={() => navigate(`/dhcp/reservations?scope=${encodeURIComponent(reservation.scopeId)}`)}>
                <BookmarkCheck /> {t("Voir la réservation")}
              </Button>
            )}
            {lease && live && perms.can("leases.release") && (
              <Button variant="outline" size="sm" onClick={() => setReleasing(true)}>
                <Unplug /> {t("Libérer")}
              </Button>
            )}
          </>
        }
      />

      <div className="grid gap-4 lg:grid-cols-5">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle icon={MonitorSmartphone} className="text-base">
              {t("Appareil")}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
              <Field label="IP" value={ip} mono copy />
              <Field label="MAC" value={mac} mono copy />
              {info?.manufacturer && <Field label={t("Fabricant")} value={info.manufacturer} />}
              {lease?.clientId && <Field label={t("Id. client")} value={lease.clientId} mono />}
              <Field label={t("Nom d'hôte")} value={lease?.hostname || reservation?.hostname || lease6?.hostname} />
              {lease?.dnsName && <Field label={t("Nom DNS")} value={lease.dnsName.replace(/\.$/, "")} mono copy />}
              {lease && (
                <>
                  <Field label={t("Bail depuis")} value={formatDateTime(lease.starts)} />
                  <Field label={t("Fin du bail")} value={`${formatDateTime(lease.ends)} (${formatRelativeShort(lease.ends)})`} />
                  <Field label={t("Arrivée")} value={lease.giaddr ? t("relais {ip}", { ip: lease.giaddr }) : tr("directe", "direct")} />
                  {lease.circuitId && <Field label="Circuit-id" value={lease.circuitId} mono />}
                  {lease.remoteId && <Field label="Remote-id" value={lease.remoteId} mono />}
                  {lease.servedBy && <Field label={t("Nœud")} value={lease.servedBy} />}
                </>
              )}
              {device.data?.firstSeen && (
                <Field label={t("Premier bail")} value={`${formatDateTime(device.data.firstSeen)} (${formatRelativeShort(device.data.firstSeen)})`} />
              )}
              {info?.lastSeen && <Field label={t("Dernière activité")} value={`${formatDateTime(info.lastSeen)} (${formatRelativeShort(info.lastSeen)})`} />}
              {reservation?.description && <Field label={t("Réservation")} value={reservation.description} />}
            </dl>
            {info?.note && (
              <p className="mt-4 border-l-2 pl-3 text-sm break-words whitespace-pre-wrap text-muted-foreground" data-testid="device-note">
                {info.note}
              </p>
            )}
            {!lease && !reservation && !lease6 && (
              <p className="mt-4 text-sm text-muted-foreground">
                {t("Aucun bail ni réservation pour ce client. Il a peut-être une IP fixe, ou son bail a expiré il y a plus de 24 h.")}
              </p>
            )}
          </CardContent>
        </Card>

        <Card className="lg:col-span-3">
          <CardHeader className="flex flex-row items-start justify-between gap-2">
            <div className="space-y-1.5">
              <CardTitle icon={Globe} className="text-base">{t("Domaines les plus demandés")}</CardTitle>
              <CardDescription>
                {t("Sur ses {n} dernières requêtes DNS (ce nœud).", { n: fmtInt.format(dnsItems.length) })}
              </CardDescription>
            </div>
            {ip && (
              <Button asChild variant="ghost" size="sm">
                <Link to={`/logs?tab=dns&client=${encodeURIComponent(ip)}`}>
                  <SearchCode /> {t("Journal complet")}
                </Link>
              </Button>
            )}
          </CardHeader>
          <CardContent>
            {dnsLogOff ? (
              <p className="text-sm text-muted-foreground">{t("Le journal des requêtes DNS est coupé (Journaux > Réglages).")}</p>
            ) : !ip ? (
              <p className="text-sm text-muted-foreground">{t("IP inconnue : pas de requêtes à montrer.")}</p>
            ) : (
              <Loaded query={dns}>
                <BarList items={top} loading={dns.isPending} empty={t("Aucune requête récente de ce client.")} />
              </Loaded>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card className="min-w-0">
          <CardHeader>
            <CardTitle icon={ScrollText} className="text-base">{t("Dernières requêtes DNS")}</CardTitle>
          </CardHeader>
          <CardContent>
            <Loaded query={dns}>
              <DnsMini items={dnsItems.slice(0, 15)} loading={!!ip && dns.isPending} />
            </Loaded>
          </CardContent>
        </Card>
        <Card className="min-w-0">
          <CardHeader className="flex flex-row items-start justify-between gap-2">
            <CardTitle icon={History} className="text-base">{t("Historique DHCP")}</CardTitle>
            {logKey && (
              <Button asChild variant="ghost" size="sm">
                <Link to={`/logs?tab=dhcp&q=${encodeURIComponent(logKey)}`}>
                  <History /> {t("Tout voir")}
                </Link>
              </Button>
            )}
          </CardHeader>
          <CardContent>
            <Loaded query={dhcpLog}>
              <DhcpMini items={(dhcpLog.data?.items ?? []).slice(0, 15)} loading={!!logKey && dhcpLog.isPending} />
            </Loaded>
          </CardContent>
        </Card>
        {modules.blocking && ip && (
          <Card className="min-w-0">
            <CardHeader>
              <CardTitle icon={ShieldBan} className="text-base">
                {t("Domaines bloqués")}
              </CardTitle>
              <CardDescription>{t("Sur ses 100 derniers blocages.")}</CardDescription>
            </CardHeader>
            <CardContent>
              <Loaded query={blocked}>
                <BarList items={topBlocked} loading={blocked.isPending} empty={t("Rien de bloqué récemment.")} tone="warning" />
              </Loaded>
            </CardContent>
          </Card>
        )}
        {mine6.length > 0 && (
          <Card className="min-w-0" data-testid="client-leases6">
            <CardHeader className="flex flex-row items-start justify-between gap-2">
              <CardTitle icon={Network} className="text-base">{t("Adresses IPv6 (DHCPv6)")}</CardTitle>
              <Button asChild variant="ghost" size="sm">
                <Link to="/dhcp/leases?v=6">{t("Voir les baux IPv6")}</Link>
              </Button>
            </CardHeader>
            <CardContent>
              <ul className="divide-y text-sm">
                {mine6.map((l) => (
                  <li key={`${l.scopeId}/${l.ip}`} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2 first:pt-0 last:pb-0">
                    <span className="min-w-0">
                      <span className="block font-mono break-all">{l.ip}</span>
                      <span className="block text-xs text-muted-foreground">
                        {l.scopeName} · {formatRelativeShort(l.ends)}
                      </span>
                    </span>
                    <LeaseStateBadge state={l.state} />
                  </li>
                ))}
              </ul>
              <p className="mt-3 font-mono text-xs break-all text-muted-foreground">DUID {lease6.duid}</p>
            </CardContent>
          </Card>
        )}
        {mine.length > 1 && (
          <Card className="min-w-0">
            <CardHeader>
              <CardTitle icon={Timer} className="text-base">{t("Autres baux (24 h)")}</CardTitle>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>IP</TableHead>
                    <TableHead>{t("Étendue")}</TableHead>
                    <TableHead>{t("État")}</TableHead>
                    <TableHead>{t("Fin")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {mine.slice(1).map((l) => (
                    <TableRow key={`${l.scopeId}/${l.ip}`}>
                      <TableCell className="font-mono text-sm">{l.ip}</TableCell>
                      <TableCell>{l.scopeName}</TableCell>
                      <TableCell>
                        <LeaseStateBadge state={l.state} />
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">{formatRelativeShort(l.ends)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        )}
      </div>

      {editing && <DeviceDialog id={deviceId} device={info} onClose={() => setEditing(false)} />}
      {releasing && lease && (
        <ConfirmDialog
          open={releasing}
          onOpenChange={setReleasing}
          title={t("Libérer {ip} ?", { ip: lease.ip ?? "" })}
          description={t("À son prochain renouvellement, le client reçoit un refus et redemande une adresse.")}
          confirmLabel={t("Libérer")}
          destructive
          onConfirm={() => release.mutateAsync(lease)}
        />
      )}
    </>
  )
}

function Field({ label, value, mono, copy }: { label: string; value?: string | null; mono?: boolean; copy?: boolean }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className={cn("flex min-w-0 items-center gap-1", mono && "font-mono text-xs")}>
        <span className="truncate" title={value ?? undefined}>
          {value || "—"}
        </span>
        {copy && value && <CopyButton value={value} iconOnly variant="ghost" size="icon-sm" label={t("Copier {n}", { n: label })} />}
      </dd>
    </>
  )
}

/** Content of a card, or why it could not be loaded: an empty list would say that the client did nothing. */
function Loaded({ query: q, children }: { query: UseQueryResult; children: React.ReactNode }) {
  if (q.isLoadingError) return <LoadError error={q.error} onRetry={() => void q.refetch()} retrying={q.isFetching} />
  return children
}

function BarList({ items, loading, empty, tone }: { items: [string, number][]; loading: boolean; empty: string; tone?: "warning" }) {
  if (loading) return <p className="text-sm text-muted-foreground">{t("Chargement…")}</p>
  if (items.length === 0) return <p className="text-sm text-muted-foreground">{empty}</p>
  const max = items[0][1]
  return (
    <ul className="space-y-1.5">
      {items.map(([n, c]) => (
        <li key={n} className="relative flex items-center justify-between gap-3 overflow-hidden rounded-md px-2 py-1 text-sm">
          <span
            aria-hidden
            className={cn("absolute inset-y-0 left-0 rounded-md", tone === "warning" ? "bg-warning/15" : "bg-brand/10")}
            style={{ width: `${(c / max) * 100}%` }}
          />
          <SiteLogo domain={n} className="relative" />
          <span className="relative flex-1 truncate font-mono text-xs" title={n}>
            {n}
          </span>
          <span className="relative tabular-nums text-muted-foreground">{fmtInt.format(c)}</span>
        </li>
      ))}
    </ul>
  )
}

function DnsMini({ items, loading }: { items: DnsLogEntry[]; loading: boolean }) {
  if (loading) return <p className="text-sm text-muted-foreground">{t("Chargement…")}</p>
  if (items.length === 0) return <p className="text-sm text-muted-foreground">{t("Aucune requête.")}</p>
  return (
    <Table>
      <TableBody>
        {items.map((e) => {
          const at = logTime(e.time)
          return (
            <TableRow key={e.id}>
              <TableCell className="w-16 text-xs whitespace-nowrap text-muted-foreground" title={at.title}>
                {at.short}
              </TableCell>
              <TableCell className="max-w-56 truncate font-mono text-xs" title={e.name}>
                {e.name}
              </TableCell>
              <TableCell className="text-xs">{e.type}</TableCell>
              <TableCell className="text-right">
                {e.source === "blocked" || e.source === "refused" || e.source === "error" ? (
                  <Badge variant="outline" className={dnsSourceClass[e.source]}>
                    {dnsSourceLabel[e.source]}
                  </Badge>
                ) : (
                  <Badge variant="outline" className={rcodeClass(e.rcode)}>
                    {e.rcode}
                  </Badge>
                )}
              </TableCell>
            </TableRow>
          )
        })}
      </TableBody>
    </Table>
  )
}

function DhcpMini({ items, loading }: { items: DhcpLogEntry[]; loading: boolean }) {
  if (loading) return <p className="text-sm text-muted-foreground">{t("Chargement…")}</p>
  if (items.length === 0) return <p className="text-sm text-muted-foreground">{t("Aucun événement.")}</p>
  return (
    <Table>
      <TableBody>
        {items.map((e) => {
          const at = logTime(e.time)
          return (
            <TableRow key={e.id}>
              <TableCell className="w-16 text-xs whitespace-nowrap text-muted-foreground" title={at.title}>
                {at.short}
              </TableCell>
              <TableCell>
                {e.event && (
                  <Badge variant="outline" className={dhcpEventClass[e.event]}>
                    {dhcpEventShort[e.event]}
                  </Badge>
                )}
              </TableCell>
              <TableCell className="font-mono text-xs">{e.ip}</TableCell>
              <TableCell className="hidden max-w-40 truncate text-xs text-muted-foreground sm:table-cell" title={serverText(e.detail) || e.scopeName}>
                {serverText(e.detail) || e.scopeName}
              </TableCell>
            </TableRow>
          )
        })}
      </TableBody>
    </Table>
  )
}
