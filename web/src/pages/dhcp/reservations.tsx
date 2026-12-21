import * as React from "react"
import { Link, useSearchParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { BookmarkCheck, Download, FileUp, Pencil, Plus, Trash2 } from "lucide-react"
import { api } from "@/api/client"
import { qk, reservationsQuery, scopesQuery } from "@/api/queries"
import type { Reservation, Scope } from "@/api/types"
import { BulkDeleteButton } from "@/components/bulk-delete"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { DataTable, SortHeader, type ColumnDef } from "@/components/data-table"
import { EmptyState } from "@/components/empty-state"
import { PageHeader } from "@/components/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { WriteGuard } from "@/components/read-only"
import { useUndoToast } from "@/components/undo-toast"
import { usePermissions } from "@/hooks/use-cluster"
import { clientPath } from "@/lib/clients"
import { downloadCsv, fileDate } from "@/lib/csv"
import { ipToInt } from "@/lib/dhcp"
import { formatDateTime, formatRelative } from "@/lib/format"
import { t, tr } from "@/lib/i18n"
import { Reservations6 } from "./dhcp6-reservations"
import { ReservationDialog } from "./reservation-dialog"
import { ReservationImportDialog } from "./reservation-import-dialog"

/** Same columns as the import expects, so an export can be edited and imported again. */
function exportReservations(items: Reservation[], scopes: Scope[], scopeName?: string) {
  const net = new Map(scopes.map((s) => [s.id, s.network ?? ""]))
  const rows = items.map((r) => [r.scopeName, net.get(r.scopeId) ?? "", r.mac, r.ip, r.hostname, r.description, r.clientId])
  const who = scopeName ? `-${scopeName.replace(/[^\p{L}\p{N}_-]+/gu, "_")}` : ""
  downloadCsv(`leazone-reservations${who}-${fileDate()}.csv`, ["scope", "network", "mac", "ip", "hostname", "description", "clientId"], rows)
}

const hasBoot = (r: Reservation) => !!(r.nextServer || r.bootFile || (r.options ?? []).length > 0)

export default function ReservationsPage() {
  const qc = useQueryClient()
  const perms = usePermissions()
  const canWrite = perms.can("leases.write")
  const [params, setParams] = useSearchParams()
  const scope = params.get("scope") ?? ""
  const list = useQuery(reservationsQuery(scope || undefined))
  const scopes = useQuery(scopesQuery)
  const [editing, setEditing] = React.useState<{ r: Reservation | null } | null>(null)
  const [deleting, setDeleting] = React.useState<Reservation | null>(null)
  const [importing, setImporting] = React.useState(false)
  const disabledScopes = React.useMemo(
    () => new Set((scopes.data?.items ?? []).filter((s) => s.enabled === false).map((s) => s.id)),
    [scopes.data],
  )

  // ⌘K "Nouvelle réservation" lands here with ?new=1.
  React.useEffect(() => {
    if (params.get("new") === "1") {
      if (canWrite) setEditing({ r: null })
      setParams(
        (p) => {
          const n = new URLSearchParams(p)
          n.delete("new")
          return n
        },
        { replace: true },
      )
    }
  }, [params, setParams, canWrite])

  const undoToast = useUndoToast()
  const remove = useMutation({
    mutationFn: (id: string) => api.deleteTracked("/dhcp/reservations/{id}", { params: { id } }),
    onSuccess: (entry) => {
      undoToast(t("Réservation supprimée."), entry)
      void qc.invalidateQueries({ queryKey: qk.dhcp })
      void qc.invalidateQueries({ queryKey: qk.vlans })
    },
  })

  const columns = React.useMemo<ColumnDef<Reservation>[]>(() => {
    /** Host name and badges of a reservation. */
    const host = (r: Reservation) => (
      <div className="flex flex-wrap items-center gap-1.5">
        {r.hostname || <span className="text-muted-foreground">—</span>}
        {hasBoot(r) && (
          <Badge variant="outline" title={t("Démarrage réseau ou options propres à cet appareil")}>
            options
          </Badge>
        )}
        {disabledScopes.has(r.scopeId) && (
          <Badge variant="outline" className="border-warning/50 text-warning @2xl:hidden">
            {t("étendue désactivée")}
          </Badge>
        )}
      </div>
    )
    return [
      {
        accessorKey: "ip",
        header: ({ column }) => <SortHeader column={column} title="IP" />,
        sortFn: (a, b) => (ipToInt(a.original.ip) ?? 0) - (ipToInt(b.original.ip) ?? 0),
        cell: ({ row }) => (
          <div>
            <span className="font-mono text-sm">{row.original.ip}</span>
            {/* Narrow screens: the name and MAC columns are hidden, they go here. */}
            <div className="text-sm @md:hidden">{host(row.original)}</div>
            <span className="block font-mono text-xs text-muted-foreground @lg:hidden">
              {row.original.mac || (row.original.clientId && `id ${row.original.clientId}`)}
            </span>
          </div>
        ),
      },
      {
        id: "client",
        accessorFn: (r) => `${r.mac ?? ""} ${r.clientId ?? ""}`,
        header: t("MAC / identifiant"),
        enableSorting: false,
        meta: { className: "hidden @lg:table-cell" },
        cell: ({ row }) =>
          row.original.mac ? (
            <Link to={clientPath(row.original)} className="font-mono text-xs hover:underline" title={t("Fiche du client")}>
              {row.original.mac}
            </Link>
          ) : (
            <span className="font-mono text-xs" title={t("Identifiant client (option 61)")}>
              id {row.original.clientId}
            </span>
          ),
      },
      {
        id: "hostname",
        accessorFn: (r) => r.hostname ?? "",
        header: ({ column }) => <SortHeader column={column} title={t("Nom d'hôte")} />,
        meta: { className: "hidden @md:table-cell" },
        cell: ({ row }) => host(row.original),
      },
      {
        id: "scope",
        accessorFn: (r) => r.scopeName ?? "",
        header: ({ column }) => <SortHeader column={column} title={t("Étendue")} />,
        meta: { className: "hidden @2xl:table-cell" },
        cell: ({ row }) => (
          <div className="flex flex-wrap items-center gap-1.5">
            {row.original.scopeName}
            {disabledScopes.has(row.original.scopeId) && (
              <Badge variant="outline" className="border-warning/50 text-warning" title={t("L'étendue ne sert plus aucun client.")}>
                {t("désactivée")}
              </Badge>
            )}
          </div>
        ),
      },
      {
        id: "description",
        accessorFn: (r) => r.description ?? "",
        header: "Description",
        enableSorting: false,
        meta: { className: "hidden @3xl:table-cell" },
        cell: ({ row }) => (
          <span className="line-clamp-2 max-w-64 text-sm text-muted-foreground">{row.original.description || "—"}</span>
        ),
      },
      {
        id: "createdAt",
        accessorFn: (r) => (r.createdAt ? new Date(r.createdAt).getTime() : 0),
        header: ({ column }) => <SortHeader column={column} title={t("Créée")} />,
        enableGlobalFilter: false,
        meta: { className: "hidden @4xl:table-cell" },
        cell: ({ row }) => (
          <span className="text-sm whitespace-nowrap text-muted-foreground" title={formatDateTime(row.original.createdAt)}>
            {formatRelative(row.original.createdAt)}
          </span>
        ),
      },
      ...(canWrite
        ? [
            {
              id: "actions",
              header: () => <span className="sr-only">Actions</span>,
              enableSorting: false,
              enableGlobalFilter: false,
              cell: ({ row }) => (
                <div className="flex justify-end gap-1">
                  <Button variant="ghost" size="icon-sm" aria-label={t("Modifier {n}", { n: row.original.ip ?? "" })} onClick={() => setEditing({ r: row.original })}>
                    <Pencil />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    aria-label={t("Supprimer {n}", { n: row.original.ip ?? "" })}
                    className="text-muted-foreground hover:text-destructive"
                    onClick={() => setDeleting(row.original)}
                  >
                    <Trash2 />
                  </Button>
                </div>
              ),
            } satisfies ColumnDef<Reservation>,
          ]
        : []),
    ]
  }, [canWrite, disabledScopes])

  const scopeItems = scopes.data?.items ?? []
  const empty = !list.isPending && !list.isError && !scope && (list.data?.items ?? []).length === 0

  return (
    <>
      <PageHeader
        title={t("Réservations")}
        description={t("Appareils qui reçoivent toujours la même adresse IP.")}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              disabled={!list.data || (list.data.items ?? []).length === 0}
              onClick={() =>
                exportReservations(list.data?.items ?? [], scopeItems, scope ? scopeItems.find((s) => s.id === scope)?.name : undefined)
              }
            >
              <Download /> {t("Exporter CSV")}
            </Button>
            {perms.allowed("leases.write") && (
              <WriteGuard>
                <Button variant="outline" onClick={() => setImporting(true)}>
                  <FileUp /> {t("Importer CSV")}
                </Button>
              </WriteGuard>
            )}
            {perms.allowed("leases.write") && (
              <WriteGuard>
                <Button onClick={() => setEditing({ r: null })} data-shortcut="new" aria-keyshortcuts="n">
                  <Plus /> {t("Nouvelle réservation")}
                </Button>
              </WriteGuard>
            )}
          </div>
        }
      />
      {empty ? (
        <EmptyState
          icon={BookmarkCheck}
          title={t("Aucune réservation")}
          description={t("Réservez une adresse pour une imprimante, un NAS ou une caméra. Astuce : depuis la page Baux, « Convertir en réservation » le fait en un clic.")}
          action={
            canWrite && (
              <Button onClick={() => setEditing({ r: null })}>
                <Plus /> {t("Nouvelle réservation")}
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
            selectable={canWrite}
            bulkActions={(selected, clear) => (
              <BulkDeleteButton
                items={selected}
                title={(n) => tr(`Supprimer ${n} réservation${n > 1 ? "s" : ""} ?`, `Delete ${n} reservation${n === 1 ? "" : "s"}?`)}
                description={t("Ces appareils pourront recevoir une autre adresse à leur prochain renouvellement.")}
                remove={(r) => api.delete("/dhcp/reservations/{id}", { params: { id: r.id ?? "" } })}
                summary={(n) => tr(`${n} réservation${n > 1 ? "s" : ""} supprimée${n > 1 ? "s" : ""}.`, `${n} reservation${n === 1 ? "" : "s"} deleted.`)}
                onSettled={() => {
                  void qc.invalidateQueries({ queryKey: qk.dhcp })
                  void qc.invalidateQueries({ queryKey: qk.vlans })
                }}
                clear={clear}
              />
            )}
            getRowId={(r) => r.id ?? `${r.scopeId}/${r.ip}`}
            searchPlaceholder={t("IP, MAC, nom…")}
            initialSorting={[{ id: "ip", desc: false }]}
            empty={t("Aucune réservation dans cette étendue.")}
            onRowClick={canWrite ? (r) => setEditing({ r }) : undefined}
            toolbar={
              <Select
                value={scope || "all"}
                onValueChange={(v) =>
                  setParams(
                    (p) => {
                      const n = new URLSearchParams(p)
                      if (v === "all") n.delete("scope")
                      else n.set("scope", v)
                      return n
                    },
                    { replace: true },
                  )
                }
              >
                <SelectTrigger className="w-48" aria-label={t("Filtrer par étendue")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("Toutes les étendues")}</SelectItem>
                  {scope && !scopeItems.some((s) => s.id === scope) && <SelectItem value={scope}>{t("Étendue {id}", { id: scope })}</SelectItem>}
                  {scopeItems.map((s) => (
                    <SelectItem key={s.id} value={s.id ?? ""}>
                      {s.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            }
          />
        </div>
      )}

      <Reservations6 />

      <ReservationImportDialog
        open={importing}
        onOpenChange={setImporting}
        scopes={scopeItems}
        defaultScopeId={scope || undefined}
      />
      <ReservationDialog
        open={!!editing}
        onOpenChange={(o) => !o && setEditing(null)}
        reservation={editing?.r ?? null}
        defaultScopeId={scope || undefined}
      />
      {deleting && (
        <ConfirmDialog
          open={!!deleting}
          onOpenChange={(o) => !o && setDeleting(null)}
          title={t("Supprimer la réservation de {ip} ?", { ip: deleting.ip ?? "" })}
          description={t("{n} pourra recevoir une autre adresse à son prochain renouvellement.", {
            n: deleting.hostname || deleting.mac || deleting.clientId || "",
          })}
          confirmLabel={t("Supprimer")}
          destructive
          onConfirm={() => remove.mutateAsync(deleting.id ?? "")}
        />
      )}
    </>
  )
}
