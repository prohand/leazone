import * as React from "react"
import { Link, useNavigate, useSearchParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Download, EyeOff, MonitorSmartphone, MoreHorizontal, Pencil, SearchCode } from "lucide-react"
import { DeviceIcon } from "@/components/device-icon"
import { api } from "@/api/client"
import { inventoryQuery, qk } from "@/api/queries"
import type { InventoryDevice } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { DataTable, SortHeader, type ColumnDef } from "@/components/data-table"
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
import { useUndoToast } from "@/components/undo-toast"
import { useDebounced } from "@/hooks/use-debounced"
import { usePermissions } from "@/hooks/use-cluster"
import { clientPath } from "@/lib/clients"
import { downloadCsv, fileDate } from "@/lib/csv"
import { ipToInt, vlanLabel } from "@/lib/dhcp"
import { formatDateTime, formatRelativeShort } from "@/lib/format"
import { t } from "@/lib/i18n"
import { matchesSearch } from "@/lib/search"
import { DeviceDialog, RandomMacBadge, TagList } from "./device-dialog"

type Device = InventoryDevice

const title = (d: Device) => d.name || d.hostname
const ms = (v?: string | null) => (v ? new Date(v).getTime() : 0)

/** Searched text of each column (also used by the CSV export). */
const searchOf = {
  name: (d: Device) => `${d.name} ${d.hostname} ${d.note} ${d.tags.join(" ")}`,
  ip: (d: Device) => d.ips.join(" "),
  mac: (d: Device) => `${d.mac} ${d.manufacturer} ${d.randomMac ? t("MAC aléatoire") : ""}`,
  scope: (d: Device) => `${d.scopeName} ${d.vlanId ?? ""}`,
}

function exportDevices(items: Device[]) {
  const header = [t("Nom"), t("Nom d'hôte"), "IP", "MAC", t("Fabricant"), t("Étendue"), "VLAN", t("Première vue"), t("Dernière activité"), t("État"), t("Réservé"), t("Étiquettes"), t("Note")]
  downloadCsv(
    `leazone-appareils-${fileDate()}.csv`,
    header,
    items.map((d) => [
      d.name,
      d.hostname,
      d.ips.join(" "),
      d.mac,
      d.randomMac ? t("MAC aléatoire") : d.manufacturer,
      d.scopeName,
      d.vlanId ?? "",
      d.firstSeen ? formatDateTime(d.firstSeen) : "",
      d.lastSeen ? formatDateTime(d.lastSeen) : "",
      d.active ? t("actif") : t("inactif"),
      d.reserved ? t("oui") : t("non"),
      d.tags.join(", "),
      d.note,
    ]),
  )
}

/** Addresses of a device, three at most. */
function Addresses({ device: { ips, active } }: { device: Device }) {
  return (
    <div className="font-mono text-sm" title={ips.length > 0 && !active ? t("Dernière adresse connue") : undefined}>
      {ips.slice(0, 3).map((ip) => (
        <span key={ip} className={ip.includes(":") ? "block text-xs break-all text-muted-foreground" : active ? "block" : "block text-muted-foreground"}>
          {ip}
        </span>
      ))}
      {ips.length > 3 && (
        <span className="block text-xs text-muted-foreground" title={ips.slice(3).join("\n")}>
          +{ips.length - 3}
        </span>
      )}
      {ips.length === 0 && <span className="text-muted-foreground">—</span>}
    </div>
  )
}

function StateBadge({ active }: { active: boolean }) {
  return active ? (
    <Badge variant="outline" className="border-transparent bg-success/10 text-success">
      <span className="size-1.5 shrink-0 rounded-full bg-current" aria-hidden />
      {t("actif")}
    </Badge>
  ) : (
    <Badge variant="outline" className="text-muted-foreground">
      {t("inactif")}
    </Badge>
  )
}

export default function DevicesPage() {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const canWrite = usePermissions().can("leases.write")
  const [params, setParams] = useSearchParams()
  const list = useQuery(inventoryQuery)
  const items = React.useMemo(() => list.data?.items ?? [], [list.data])

  const tag = params.get("tag") ?? ""
  const state = params.get("state") ?? ""
  const vlan = params.get("vlan") ?? ""
  const setParam = React.useCallback(
    (key: string, value: string | undefined) =>
      setParams(
        (p) => {
          const n = new URLSearchParams(p)
          if (value) n.set(key, value)
          else n.delete(key)
          return n
        },
        { replace: true },
      ),
    [setParams],
  )
  // Search text lives in local state (typing stays smooth) and is mirrored in the URL.
  const [q, setQ] = React.useState(() => params.get("q") ?? "")
  const debouncedQ = useDebounced(q, 300)
  const urlQ = params.get("q") ?? ""
  React.useEffect(() => {
    if (urlQ !== debouncedQ) setParam("q", debouncedQ || undefined)
  }, [debouncedQ])
  React.useEffect(() => {
    if (urlQ !== debouncedQ) setQ(urlQ)
  }, [urlQ])

  const tags = React.useMemo(() => [...new Set(items.flatMap((d) => d.tags))].sort((a, b) => a.localeCompare(b)), [items])
  const vlans = React.useMemo(() => [...new Set(items.flatMap((d) => (d.vlanId == null ? [] : [d.vlanId])))].sort((a, b) => a - b), [items])
  const shown = React.useMemo(
    () =>
      items.filter(
        (d) =>
          (!tag || d.tags.includes(tag)) &&
          (!vlan || (vlan === "none" ? d.vlanId == null : String(d.vlanId) === vlan)) &&
          (!state ||
            (state === "active" && d.active) ||
            (state === "inactive" && !d.active) ||
            (state === "reserved" && d.reserved) ||
            (state === "random" && d.randomMac) ||
            (state === "unnamed" && !d.name)),
      ),
    [items, tag, vlan, state],
  )

  const [editing, setEditing] = React.useState<Device | null>(null)
  const [forgetting, setForgetting] = React.useState<Device | null>(null)
  const undoToast = useUndoToast()
  const forget = useMutation({
    mutationFn: (d: Device) => api.deleteTracked("/devices/{id}", { params: { id: d.id } }),
    onSuccess: (entry) => {
      undoToast(t("Appareil oublié."), entry)
      void qc.invalidateQueries({ queryKey: qk.dhcp })
    },
  })

  const columns = React.useMemo<ColumnDef<Device>[]>(
    () => [
      {
        id: "name",
        accessorFn: searchOf.name,
        header: ({ column }) => <SortHeader column={column} title={t("Nom")} />,
        // Devices without a name go last.
        sortFn: (a, b) => Number(!title(a.original)) - Number(!title(b.original)) || title(a.original).localeCompare(title(b.original)),
        cell: ({ row }) => {
          const d = row.original
          return (
            <div className="flex min-w-0 items-start gap-2">
              <DeviceIcon names={[d.name, d.hostname]} className="mt-0.5" />
              <div className="min-w-0">
                <Link to={clientPath({ mac: d.mac, ip: d.id })} className="block max-w-36 truncate font-medium hover:underline @lg:max-w-56" title={d.note || t("Fiche du client")}>
                  {title(d) || <span className="font-normal text-muted-foreground">{t("sans nom")}</span>}
                </Link>
                {d.name && d.hostname && d.name !== d.hostname && (
                  <span className="block max-w-36 truncate text-xs text-muted-foreground @lg:max-w-56" title={t("Nom d'hôte")}>
                    {d.hostname}
                  </span>
                )}
                {/* Narrow screens: the IP and MAC columns are hidden, they go here. */}
                <div className="@md:hidden">
                  <Addresses device={d} />
                </div>
                {d.mac && <span className="block font-mono text-xs text-muted-foreground @lg:hidden">{d.mac}</span>}
                {d.tags.length > 0 && (
                  <div className="mt-1 flex flex-wrap gap-1">
                    <TagList tags={d.tags} onPick={(x) => setParam("tag", x)} />
                  </div>
                )}
              </div>
            </div>
          )
        },
      },
      {
        id: "ip",
        accessorFn: searchOf.ip,
        header: ({ column }) => <SortHeader column={column} title="IP" />,
        sortFn: (a, b) => (ipToInt(a.original.ips[0] ?? "") ?? Infinity) - (ipToInt(b.original.ips[0] ?? "") ?? Infinity) || a.id.localeCompare(b.id),
        meta: { className: "hidden @md:table-cell" },
        cell: ({ row }) => <Addresses device={row.original} />,
      },
      {
        id: "mac",
        accessorFn: searchOf.mac,
        header: "MAC",
        enableSorting: false,
        meta: { className: "hidden @lg:table-cell" },
        cell: ({ row }) => {
          const d = row.original
          return (
            <div>
              <span className="font-mono text-xs">{d.mac || "—"}</span>
              {d.randomMac ? (
                <span className="mt-1 block">
                  <RandomMacBadge />
                </span>
              ) : (
                d.manufacturer && (
                  <span className="block max-w-44 truncate text-xs text-muted-foreground" title={d.manufacturer}>
                    {d.manufacturer}
                  </span>
                )
              )}
            </div>
          )
        },
      },
      {
        id: "scope",
        accessorFn: searchOf.scope,
        header: ({ column }) => <SortHeader column={column} title={t("Étendue")} />,
        meta: { className: "hidden @3xl:table-cell" },
        cell: ({ row }) => (
          <div className="text-sm">
            <span>{row.original.scopeName || "—"}</span>
            {row.original.scopeName && <span className="block text-xs text-muted-foreground">{vlanLabel(row.original.vlanId)}</span>}
          </div>
        ),
      },
      {
        id: "lastSeen",
        accessorFn: (d) => ms(d.lastSeen),
        header: ({ column }) => <SortHeader column={column} title={t("Dernière activité")} />,
        enableGlobalFilter: false,
        meta: { className: "hidden @2xl:table-cell" },
        cell: ({ row }) => (
          <span className="text-sm whitespace-nowrap" title={row.original.lastSeen ? formatDateTime(row.original.lastSeen) : undefined}>
            {row.original.lastSeen ? formatRelativeShort(row.original.lastSeen) : "—"}
          </span>
        ),
      },
      {
        id: "state",
        accessorFn: (d) => (d.active ? 0 : 1),
        header: ({ column }) => <SortHeader column={column} title={t("État")} />,
        enableGlobalFilter: false,
        cell: ({ row }) => (
          <div className="flex flex-wrap gap-1">
            <StateBadge active={row.original.active} />
            {row.original.reserved && (
              <Badge variant="outline" className="border-brand/40 text-brand">
                {t("réservé")}
              </Badge>
            )}
          </div>
        ),
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("Actions")}</span>,
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => {
          const d = row.original
          return (
            <div className="flex justify-end">
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="ghost" size="icon-sm" aria-label={t("Actions pour {ip}", { ip: title(d) || d.id })}>
                    <MoreHorizontal />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-60">
                  <DropdownMenuLabel className="truncate">{title(d) || d.id}</DropdownMenuLabel>
                  <DropdownMenuSeparator />
                  {canWrite && (
                    <DropdownMenuItem onSelect={() => setEditing(d)}>
                      <Pencil /> {t("Nom et étiquettes")}
                    </DropdownMenuItem>
                  )}
                  <DropdownMenuItem onSelect={() => navigate(clientPath({ mac: d.mac, ip: d.id }))}>
                    <MonitorSmartphone /> {t("Fiche du client")}
                  </DropdownMenuItem>
                  {d.ips[0] && (
                    <DropdownMenuItem onSelect={() => navigate(`/logs?tab=dns&client=${encodeURIComponent(d.ips[0])}`)}>
                      <SearchCode /> {t("Requêtes DNS de ce client")}
                    </DropdownMenuItem>
                  )}
                  {canWrite && !d.active && !d.reserved && (
                    <>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem variant="destructive" onSelect={() => setForgetting(d)}>
                        <EyeOff /> {t("Oublier")}
                      </DropdownMenuItem>
                    </>
                  )}
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
          )
        },
      },
    ],
    [canWrite, navigate, setParam],
  )

  const active = items.filter((d) => d.active).length
  return (
    <>
      <PageHeader
        title={t("Appareils")}
        description={
          list.data
            ? t("Appareils connus : {n}, actifs : {a}.", { n: items.length, a: active })
            : t("Tous les appareils connus, actifs ou non.")
        }
        actions={
          <Button
            variant="outline"
            size="sm"
            disabled={!list.data}
            onClick={() => exportDevices(shown.filter((d) => matchesSearch(Object.values(searchOf).map((f) => f(d)), q)))}
          >
            <Download /> {t("Exporter CSV")}
          </Button>
        }
      />
      <div className="@container">
        <DataTable
          columns={columns}
          data={list.data ? shown : undefined}
          loading={list.isPending}
          error={list.error}
          onRetry={() => void list.refetch()}
          retrying={list.isFetching}
          getRowId={(d) => d.id}
          search={q}
          onSearchChange={setQ}
          searchPlaceholder={t("Nom, IP, MAC, fabricant, étiquette…")}
          initialSorting={[{ id: "lastSeen", desc: true }]}
          empty={items.length === 0 ? t("Aucun appareil vu pour le moment.") : t("Aucun appareil pour ces filtres.")}
          activeFilters={[state, vlan, tag].filter(Boolean).length}
          filters={
            <>
              <Select value={state || "all"} onValueChange={(v) => setParam("state", v === "all" ? undefined : v)}>
                <SelectTrigger className="w-40" aria-label={t("Filtrer par état")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("Tous les états")}</SelectItem>
                  <SelectItem value="active">{t("Actifs")}</SelectItem>
                  <SelectItem value="inactive">{t("Inactifs")}</SelectItem>
                  <SelectItem value="reserved">{t("Réservés")}</SelectItem>
                  <SelectItem value="random">{t("MAC aléatoire")}</SelectItem>
                  <SelectItem value="unnamed">{t("Sans nom donné")}</SelectItem>
                </SelectContent>
              </Select>
              <Select value={vlan || "all"} onValueChange={(v) => setParam("vlan", v === "all" ? undefined : v)}>
                <SelectTrigger className="w-40" aria-label={t("Filtrer par VLAN")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("Tous les VLAN")}</SelectItem>
                  <SelectItem value="none">{t("Sans VLAN")}</SelectItem>
                  {vlan && vlan !== "none" && !vlans.includes(Number(vlan)) && <SelectItem value={vlan}>VLAN {vlan}</SelectItem>}
                  {vlans.map((v) => (
                    <SelectItem key={v} value={String(v)}>
                      {vlanLabel(v)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {(tags.length > 0 || tag) && (
                <Select value={tag ? `t:${tag}` : "all"} onValueChange={(v) => setParam("tag", v === "all" ? undefined : v.slice(2))}>
                  <SelectTrigger className="w-44" aria-label={t("Filtrer par étiquette")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t("Toutes les étiquettes")}</SelectItem>
                    {[...new Set(tag ? [...tags, tag] : tags)].map((x) => (
                      <SelectItem key={x} value={`t:${x}`}>
                        {x}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
            </>
          }
        />
      </div>
      <p className="mt-2 text-xs text-muted-foreground">
        {t("Actif : a un bail en cours, ou a posé une question DNS à ce nœud depuis moins d'une heure. Un appareil à IP fixe sans nom donné quitte la liste après 24 h sans question DNS.")}
      </p>
      {editing && <DeviceDialog id={editing.id} device={editing} allTags={tags} onClose={() => setEditing(null)} />}
      {forgetting && (
        <ConfirmDialog
          open
          onOpenChange={(o) => !o && setForgetting(null)}
          title={t("Oublier {n} ?", { n: title(forgetting) || forgetting.id })}
          description={t("Son nom, sa note et ses étiquettes sont supprimés. S'il revient sur le réseau, il est annoncé comme nouveau.")}
          confirmLabel={t("Oublier")}
          destructive
          onConfirm={() => forget.mutateAsync(forgetting)}
        />
      )}
    </>
  )
}
