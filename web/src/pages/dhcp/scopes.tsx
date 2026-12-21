import * as React from "react"
import { Link, useNavigate, useSearchParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { BookmarkCheck, Grid3x3, MoreHorizontal, Network, Pencil, Plus, Timer, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk, scopesQuery } from "@/api/queries"
import type { Scope } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { DataTable, SortHeader, type ColumnDef } from "@/components/data-table"
import { DhcpStatusBanner, ModeBadge, ScopeUsageLine } from "@/components/dhcp"
import { EmptyState } from "@/components/empty-state"
import { PageHeader } from "@/components/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Switch } from "@/components/ui/switch"
import { WriteGuard } from "@/components/read-only"
import { useUndoToast } from "@/components/undo-toast"
import { usePermissions } from "@/hooks/use-cluster"
import { activeLeasesLabel, fmtInt, scopeInputOf } from "@/lib/dhcp"
import { t } from "@/lib/i18n"
import { Dhcp6Card } from "./dhcp6-card"
import { Dhcp6Scopes } from "./dhcp6-scopes"
import { ScopeDialog } from "./scope-dialog"

/** "192.168.20.100 – 192.168.20.199" -> ".100 – .199" when both share the first three octets. */
function shortRange(a = "", b = "") {
  const pa = a.split(".")
  const pb = b.split(".")
  if (pa.length === 4 && pb.length === 4 && pa.slice(0, 3).join(".") === pb.slice(0, 3).join("."))
    return `.${pa[3]} – .${pb[3]}`
  return `${a} – ${b}`
}

export default function ScopesPage() {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const perms = usePermissions()
  const canConfig = perms.can("config.write")
  const [params, setParams] = useSearchParams()
  const list = useQuery(scopesQuery)
  const [editing, setEditing] = React.useState<{ scope: Scope | null; vlanId?: number } | null>(null)
  const [deleting, setDeleting] = React.useState<Scope | null>(null)
  const [disabling, setDisabling] = React.useState<Scope | null>(null)

  // ⌘K "Nouvelle étendue" and the VLAN cards land here with ?new=1 (&vlan=20).
  React.useEffect(() => {
    if (params.get("new") === "1") {
      const v = Number(params.get("vlan"))
      if (canConfig) setEditing({ scope: null, vlanId: Number.isInteger(v) && v > 0 ? v : undefined })
      setParams({}, { replace: true })
    }
  }, [params, setParams, canConfig])

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: qk.dhcp })
    void qc.invalidateQueries({ queryKey: qk.vlans })
  }
  const toggle = useMutation({
    // The API only replaces a whole scope (PUT): start from its current state on the server, not from the
    // list as last refreshed, so a change made meanwhile (other tab, other admin) is not overwritten.
    mutationFn: async (v: { s: Scope; enabled: boolean }) => {
      const id = v.s.id ?? ""
      const fresh = await api.get("/dhcp/scopes/{id}", { params: { id } })
      return api.put("/dhcp/scopes/{id}", { params: { id }, body: scopeInputOf(fresh, { enabled: v.enabled }) })
    },
    onSuccess: (_, v) => toast.success(v.enabled ? t("Étendue « {n} » activée.", { n: v.s.name ?? "" }) : t("Étendue « {n} » désactivée.", { n: v.s.name ?? "" })),
    onSettled: refresh,
  })
  const undoToast = useUndoToast()
  const remove = useMutation({
    mutationFn: (id: string) => api.deleteTracked("/dhcp/scopes/{id}", { params: { id } }),
    onSuccess: (entry) => {
      undoToast(t("Étendue supprimée."), entry)
      refresh()
      void qc.invalidateQueries({ queryKey: qk.zones })
    },
  })

  const pendingId = toggle.isPending ? toggle.variables?.s.id : undefined
  const mutateToggle = toggle.mutate

  const columns = React.useMemo<ColumnDef<Scope>[]>(
    () => [
      {
        accessorKey: "name",
        header: ({ column }) => <SortHeader column={column} title={t("Nom")} />,
        cell: ({ row }) => (
          <div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-medium">{row.original.name}</span>
              {row.original.enabled === false && (
                <Badge variant="outline" className="border-warning/50 text-warning" title={t("Leazone ne répond plus aux clients de ce réseau.")}>
                  {t("désactivée")}
                </Badge>
              )}
              {row.original.knownClientsOnly && (
                <Badge variant="outline" title={t("Seuls les appareils réservés reçoivent une adresse.")}>
                  {t("clients connus")}
                </Badge>
              )}
            </div>
            {/* Narrow screens: the network column is hidden, the network goes here. */}
            <span className="block font-mono text-xs text-muted-foreground @lg:hidden">{row.original.network}</span>
          </div>
        ),
      },
      {
        id: "vlan",
        accessorFn: (s) => (s.vlanId == null ? "" : `${s.vlanId} ${s.vlanName ?? ""}`),
        // Scopes without a VLAN go last.
        sortFn: (a, b) => (a.original.vlanId ?? 10000) - (b.original.vlanId ?? 10000),
        header: ({ column }) => <SortHeader column={column} title="VLAN" />,
        meta: { className: "hidden @xl:table-cell" },
        cell: ({ row }) =>
          row.original.vlanId == null ? (
            <span className="text-sm text-muted-foreground">—</span>
          ) : (
            <Badge variant="secondary" title={row.original.vlanName || undefined}>
              VLAN {row.original.vlanId}
            </Badge>
          ),
      },
      {
        accessorKey: "network",
        header: t("Réseau"),
        meta: { className: "hidden @lg:table-cell" },
        cell: ({ row }) => <span className="font-mono text-sm">{row.original.network}</span>,
      },
      {
        id: "range",
        accessorFn: (s) => `${s.rangeStart} ${s.rangeEnd}`,
        header: t("Plage"),
        enableSorting: false,
        meta: { className: "hidden @4xl:table-cell" },
        cell: ({ row }) => (
          <span
            className="font-mono text-xs whitespace-nowrap text-muted-foreground"
            title={`${row.original.rangeStart} – ${row.original.rangeEnd}`}
          >
            {shortRange(row.original.rangeStart, row.original.rangeEnd)}
          </span>
        ),
      },
      {
        id: "mode",
        accessorFn: (s) => s.mode ?? "none",
        header: ({ column }) => <SortHeader column={column} title={t("Mode")} />,
        enableGlobalFilter: false,
        meta: { className: "hidden @2xl:table-cell" },
        cell: ({ row }) => <ModeBadge mode={row.original.mode} />,
      },
      {
        id: "usage",
        accessorFn: (s) => s.usage?.percent ?? 0,
        header: ({ column }) => <SortHeader column={column} title={t("Remplissage")} />,
        enableGlobalFilter: false,
        meta: { className: "hidden @md:table-cell" },
        cell: ({ row }) => (
          <Link
            to={`/dhcp/scopes/${encodeURIComponent(row.original.id ?? "")}/map`}
            className="block rounded-md hover:bg-muted/60"
            title={t("Carte des adresses")}
          >
            <ScopeUsageLine usage={row.original.usage} compact />
          </Link>
        ),
      },
      {
        id: "active",
        accessorFn: (s) => s.usage?.activeLeases ?? 0,
        header: ({ column }) => <SortHeader column={column} title={t("Baux actifs")} />,
        enableGlobalFilter: false,
        meta: { className: "hidden @3xl:table-cell" },
        cell: ({ getValue }) => <span className="tabular-nums">{fmtInt.format(getValue() as number)}</span>,
      },
      {
        id: "enabled",
        accessorFn: (s) => (s.enabled === false ? 0 : 1),
        header: ({ column }) => <SortHeader column={column} title={t("Activée")} />,
        enableGlobalFilter: false,
        cell: ({ row }) => {
          const s = row.original
          return canConfig ? (
            <Switch
              checked={s.enabled !== false}
              disabled={pendingId === s.id}
              // Turning a scope off stops the DHCP of a whole network: ask first.
              onCheckedChange={(v) => (v ? mutateToggle({ s, enabled: true }) : setDisabling(s))}
              aria-label={t("Étendue {n} activée", { n: s.name ?? "" })}
            />
          ) : s.enabled === false ? (
            <Badge variant="outline">{t("non")}</Badge>
          ) : (
            <Badge variant="outline" className="border-success/40 text-success">
              {t("oui")}
            </Badge>
          )
        },
      },
      {
        id: "actions",
        header: () => <span className="sr-only">Actions</span>,
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => {
          const s = row.original
          return (
            <div className="flex justify-end">
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="ghost" size="icon-sm" aria-label={t("Actions pour {n}", { n: s.name ?? "" })}>
                    <MoreHorizontal />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-52">
                  {canConfig && (
                    <DropdownMenuItem onSelect={() => setEditing({ scope: s })}>
                      <Pencil /> {t("Modifier")}
                    </DropdownMenuItem>
                  )}
                  <DropdownMenuItem onSelect={() => navigate(`/dhcp/scopes/${encodeURIComponent(s.id ?? "")}/map`)}>
                    <Grid3x3 /> {t("Carte des adresses")}
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => navigate(`/dhcp/leases?scope=${encodeURIComponent(s.id ?? "")}`)}>
                    <Timer /> {t("Voir les baux")}
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => navigate(`/dhcp/reservations?scope=${encodeURIComponent(s.id ?? "")}`)}>
                    <BookmarkCheck /> {t("Réservations")}
                  </DropdownMenuItem>
                  {canConfig && (
                    <>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem variant="destructive" onSelect={() => setDeleting(s)}>
                        <Trash2 /> {t("Supprimer")}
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
    [canConfig, pendingId, mutateToggle, navigate],
  )

  const empty = !list.isPending && !list.isError && (list.data?.items ?? []).length === 0

  return (
    <>
      <PageHeader
        title={t("Étendues")}
        description={t("Une étendue = un réseau et la plage d'adresses que Leazone y distribue.")}
        actions={
          perms.allowed("config.write") && (
            <WriteGuard>
              <Button onClick={() => setEditing({ scope: null })} data-shortcut="new" aria-keyshortcuts="n">
                <Plus /> {t("Nouvelle étendue")}
              </Button>
            </WriteGuard>
          )
        }
      />
      <DhcpStatusBanner />
      {empty ? (
        <EmptyState
          icon={Network}
          title={t("Aucune étendue")}
          description={t("Créez une étendue pour que Leazone donne des adresses IP aux appareils d'un réseau ou d'un VLAN.")}
          action={
            canConfig && (
              <Button onClick={() => setEditing({ scope: null })}>
                <Plus /> {t("Nouvelle étendue")}
              </Button>
            )
          }
        />
      ) : (
        // Container queries: secondary columns appear when the table has room (no sideways scroll on phones).
        <div className="@container">
          <DataTable
            columns={columns}
            data={list.data?.items}
            loading={list.isPending}
            error={list.error}
            onRetry={() => void list.refetch()}
            retrying={list.isFetching}
            getRowId={(s) => s.id ?? s.name ?? ""}
            searchPlaceholder={t("Rechercher une étendue, un réseau…")}
            initialSorting={[{ id: "vlan", desc: false }]}
            empty={t("Aucune étendue.")}
            onRowClick={(s) =>
              canConfig ? setEditing({ scope: s }) : navigate(`/dhcp/leases?scope=${encodeURIComponent(s.id ?? "")}`)
            }
          />
        </div>
      )}
      <Dhcp6Card />
      <Dhcp6Scopes />

      <ScopeDialog
        open={!!editing}
        onOpenChange={(o) => !o && setEditing(null)}
        scope={editing?.scope ?? null}
        defaultVlanId={editing?.vlanId}
      />
      {deleting && (
        <ConfirmDialog
          open={!!deleting}
          onOpenChange={(o) => !o && setDeleting(null)}
          title={t("Supprimer l'étendue « {n} » ?", { n: deleting.name ?? "" })}
          description={t(
            "Ses réservations et ses baux sont supprimés aussi ({l}). Les clients perdront leur adresse au prochain renouvellement. Une confirmation d'identité est demandée.",
            { l: activeLeasesLabel(deleting.usage?.activeLeases ?? 0) },
          )}
          confirmLabel={t("Supprimer")}
          destructive
          onConfirm={() => remove.mutateAsync(deleting.id ?? "")}
        />
      )}
      {disabling && (
        <ConfirmDialog
          open={!!disabling}
          onOpenChange={(o) => !o && setDisabling(null)}
          title={t("Désactiver l'étendue « {n} » ?", { n: disabling.name ?? "" })}
          description={t(
            "Leazone ne répondra plus aux clients du réseau {r} : ils ne pourront plus obtenir ni renouveler d'adresse ({l} en ce moment). Les réservations sont conservées.",
            { r: disabling.network ?? "", l: activeLeasesLabel(disabling.usage?.activeLeases ?? 0) },
          )}
          confirmLabel={t("Désactiver")}
          destructive
          onConfirm={() => toggle.mutateAsync({ s: disabling, enabled: false })}
        />
      )}
    </>
  )
}
