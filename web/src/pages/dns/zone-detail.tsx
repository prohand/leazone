import * as React from "react"
import { Link, useNavigate, useParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ArrowLeft, Download, Globe, Lock, Pencil, Plus, Settings2, ShieldCheck, Trash2, Upload } from "lucide-react"
import { api, isApiError, ProblemType } from "@/api/client"
import { dnsViewsQuery, qk, recordsQuery, zoneQuery } from "@/api/queries"
import type { DnsRecord, RecordType } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { BulkDeleteButton } from "@/components/bulk-delete"
import { ActionsHeader, DataTable, SortHeader, type ColumnDef, type SortingFn } from "@/components/data-table"
import { EmptyState } from "@/components/empty-state"
import { BlockSpinner } from "@/components/spinner"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { WriteGuard } from "@/components/read-only"
import { useUndoToast } from "@/components/undo-toast"
import { usePermissions } from "@/hooks/use-cluster"
import { humanDuration, recordTypes } from "@/lib/dns"
import { useZoneDnssec } from "@/lib/dnssec"
import { downloadText } from "@/lib/download"
import { errorMessage, toastError } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { RecordDialog } from "./record-dialog"
import { ZoneDeleteDialog, ZoneImportDialog, ZoneSettingsDialog } from "./zone-dialogs"
import { ZoneKindBadge } from "./zones"
import { LOCALE } from "@/lib/format"

// "@" first, then natural order (host2 before host10).
const nameSort: SortingFn<DnsRecord> = (a, b) => {
  const x = a.original.name ?? ""
  const y = b.original.name ?? ""
  if (x === "@" || y === "@") return x === y ? 0 : x === "@" ? -1 : 1
  return x.localeCompare(y, LOCALE, { numeric: true })
}

type Dialog = "settings" | "import" | "delete" | null

// Records made by the DHCP are read-only: they cannot be selected for a bulk delete.
const manualRecord = (r: DnsRecord) => r.source !== "dhcp"

export default function ZoneDetailPage() {
  const { id = "" } = useParams()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const perms = usePermissions()
  const canRecords = perms.can("records.write")
  const zone = useQuery(zoneQuery(id))
  const records = useQuery(recordsQuery(id))
  const [typeFilter, setTypeFilter] = React.useState<"all" | RecordType>("all")
  const [dialog, setDialog] = React.useState<Dialog>(null)
  const [editing, setEditing] = React.useState<{ record: DnsRecord | null } | null>(null)
  const [deleting, setDeleting] = React.useState<DnsRecord | null>(null)
  const [exporting, setExporting] = React.useState(false)
  const dnssec = useZoneDnssec(id)

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: qk.records(id) })
    void qc.invalidateQueries({ queryKey: qk.zone(id) })
    void qc.invalidateQueries({ queryKey: qk.zones, exact: true })
  }
  const deleteRecord = (rid: string) => api.deleteTracked("/dns/zones/{id}/records/{rid}", { params: { id, rid } })
  const undoToast = useUndoToast()
  const remove = useMutation({
    mutationFn: deleteRecord,
    onSuccess: (entry) => {
      undoToast("Enregistrement supprimé.", entry)
      refresh()
    },
  })

  const exportZone = async () => {
    setExporting(true)
    try {
      const text = await api.get("/dns/zones/{id}/export", { params: { id } })
      downloadText(`${(zone.data?.name ?? "zone").replace(/\.$/, "")}.zone`, typeof text === "string" ? text : "")
    } catch (e) {
      toastError(e, "Export impossible")
    } finally {
      setExporting(false)
    }
  }

  const views = useQuery(dnsViewsQuery).data?.items
  const viewNames = React.useMemo(() => Object.fromEntries((views ?? []).map((v) => [v.id ?? "", v.name ?? ""])), [views])

  const columns = React.useMemo<ColumnDef<DnsRecord>[]>(
    () => [
      {
        id: "name",
        accessorFn: (r) => `${r.name ?? ""} ${r.fqdn ?? ""} ${viewNames[r.viewId ?? ""] ?? ""}`,
        sortFn: nameSort,
        header: ({ column }) => <SortHeader column={column} title="Nom" />,
        // Long names are cut (full name in the title); on narrow screens the value goes under the name.
        cell: ({ row }) => (
          <>
            <span
              className="block max-w-[9rem] truncate font-medium @md:max-w-[12rem] @3xl:max-w-[16rem] @5xl:max-w-[18rem]"
              title={row.original.fqdn ?? row.original.name}
            >
              {row.original.name}
            </span>
            <span className="block max-w-[9rem] truncate font-mono text-xs text-muted-foreground @md:max-w-[12rem] @xl:hidden" title={row.original.value}>
              {row.original.value}
            </span>
            {row.original.viewId && (
              <Badge variant="outline" className="mt-0.5 border-brand/40 text-brand" title={t("Seulement pour les clients de cette vue")}>
                {t("Vue {name}", { name: viewNames[row.original.viewId] ?? "?" })}
              </Badge>
            )}
          </>
        ),
      },
      {
        accessorKey: "type",
        header: ({ column }) => <SortHeader column={column} title="Type" />,
        cell: ({ row }) => (
          <Badge variant="outline" className="font-mono">
            {row.original.type}
          </Badge>
        ),
      },
      {
        accessorKey: "value",
        header: ({ column }) => <SortHeader column={column} title="Valeur" />,
        meta: { className: "hidden @xl:table-cell" },
        cell: ({ row }) => (
          <span className="block max-w-[10rem] truncate font-mono text-xs @3xl:max-w-[14rem] @5xl:max-w-[22rem]" title={row.original.value}>
            {row.original.value}
          </span>
        ),
      },
      {
        id: "ttl",
        accessorFn: (r) => r.ttl ?? -1,
        header: ({ column }) => <SortHeader column={column} title="TTL" />,
        enableGlobalFilter: false,
        meta: { className: "hidden @4xl:table-cell" },
        cell: ({ row }) =>
          row.original.ttl === null || row.original.ttl === undefined ? (
            <span className="text-muted-foreground">défaut</span>
          ) : (
            <span className="tabular-nums" title={humanDuration(row.original.ttl)}>
              {row.original.ttl}
            </span>
          ),
      },
      {
        id: "source",
        accessorFn: (r) => (r.source === "dhcp" ? "DHCP" : "manuel"),
        header: ({ column }) => <SortHeader column={column} title="Source" />,
        meta: { className: "hidden @4xl:table-cell" },
        cell: ({ row }) =>
          row.original.source === "dhcp" ? (
            <Badge variant="secondary">DHCP</Badge>
          ) : (
            <span className="text-xs text-muted-foreground">manuel</span>
          ),
      },
      {
        id: "actions",
        header: () => <ActionsHeader />,
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => {
          const r = row.original
          if (r.source === "dhcp")
            return (
              <div className="flex justify-end">
                <Tooltip>
                  <TooltipTrigger asChild>
                    <span className="inline-flex size-8 items-center justify-center text-muted-foreground" tabIndex={0}>
                      <Lock className="size-3.5" aria-label="Lecture seule" />
                    </span>
                  </TooltipTrigger>
                  <TooltipContent>Créé par le DHCP : lecture seule</TooltipContent>
                </Tooltip>
              </div>
            )
          if (!canRecords) return null
          return (
            <div className="flex justify-end gap-1">
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label={`Modifier ${r.name} ${r.type}`}
                onClick={() => setEditing({ record: r })}
              >
                <Pencil />
              </Button>
              <Button
                variant="ghost"
                size="icon-sm"
                className="text-muted-foreground hover:text-destructive"
                aria-label={`Supprimer ${r.name} ${r.type}`}
                onClick={() => setDeleting(r)}
              >
                <Trash2 />
              </Button>
            </div>
          )
        },
      },
    ],
    [canRecords, viewNames],
  )

  const all = records.data?.items
  const presentTypes = React.useMemo(() => new Set((all ?? []).map((r) => r.type)), [all])
  const data = React.useMemo(
    () => (all ?? []).filter((r) => typeFilter === "all" || r.type === typeFilter),
    [all, typeFilter],
  )
  // The last record of the filtered type is gone (deleted, edited): back to all types.
  React.useEffect(() => {
    if (all && typeFilter !== "all" && !presentTypes.has(typeFilter)) setTypeFilter("all")
  }, [all, presentTypes, typeFilter])

  if (zone.isPending) return <BlockSpinner />
  if (zone.isError) {
    const notFound = isApiError(zone.error, ProblemType.notFound)
    return (
      <EmptyState
        icon={Globe}
        title={notFound ? "Zone introuvable" : "Erreur"}
        description={notFound ? "Elle a peut-être été supprimée." : errorMessage(zone.error)}
        action={
          <Button asChild variant="outline">
            <Link to="/dns/zones">
              <ArrowLeft /> Retour aux zones
            </Link>
          </Button>
        }
      />
    )
  }

  const z = zone.data
  return (
    <>
      <Link
        to="/dns/zones"
        className="mb-3 inline-flex items-center gap-1 text-sm text-muted-foreground transition-colors hover:text-foreground"
      >
        <ArrowLeft className="size-4" /> Zones DNS
      </Link>
      <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0 space-y-1.5">
          <h1 className="truncate text-2xl font-semibold tracking-tight">{z.name}</h1>
          <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
            <ZoneKindBadge kind={z.kind} />
            {z.auto && <Badge variant="outline">auto</Badge>}
            {dnssec?.enabled && (
              <Badge asChild variant="outline" className="border-success/40 text-success">
                <Link to={`/dnssec/${encodeURIComponent(id)}`} title="Zone signée : voir les clés et le DS" data-testid="zone-dnssec-badge">
                  <ShieldCheck /> DNSSEC
                </Link>
              </Badge>
            )}
            <span>
              série <span className="font-mono">{z.serial ?? "—"}</span>
            </span>
            <span aria-hidden>·</span>
            <span>TTL par défaut {z.ttl !== undefined ? humanDuration(z.ttl) : "—"}</span>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" onClick={exportZone} disabled={exporting}>
            <Download /> Exporter
          </Button>
          {perms.allowed("records.write") && (
            <WriteGuard>
              <Button variant="outline" onClick={() => setDialog("import")}>
                <Upload /> Importer
              </Button>
            </WriteGuard>
          )}
          {perms.allowed("config.write") && (
            <WriteGuard className="gap-2">
              <Button variant="outline" onClick={() => setDialog("settings")}>
                <Settings2 /> Paramètres
              </Button>
              <Button
                variant="outline"
                className="text-destructive hover:text-destructive"
                onClick={() => setDialog("delete")}
              >
                <Trash2 /> Supprimer la zone
              </Button>
            </WriteGuard>
          )}
        </div>
      </div>

      {/* Container queries: the columns follow the width really available (sidebar or not). */}
      <div className="@container">
        <DataTable
          columns={columns}
          data={data}
          loading={records.isPending}
          error={records.error}
          onRetry={() => void records.refetch()}
          retrying={records.isFetching}
          selectable={canRecords && manualRecord}
          bulkActions={(selected, clear) => (
            <BulkDeleteButton
              items={selected}
              title={(n) => `Supprimer ${n} enregistrement${n > 1 ? "s" : ""} ?`}
              description="Les noms ne répondront plus. Les enregistrements créés par le DHCP ne sont pas concernés."
              remove={(r) => deleteRecord(r.id ?? "")}
              summary={(n) => `${n} enregistrement${n > 1 ? "s" : ""} supprimé${n > 1 ? "s" : ""}.`}
              onSettled={refresh}
              clear={clear}
            />
          )}
          getRowId={(r) => r.id ?? `${r.name}-${r.type}-${r.value}`}
          searchPlaceholder="Rechercher un nom, une valeur…"
          initialSorting={[{ id: "name", desc: false }]}
          empty={
            typeFilter !== "all"
              ? "Aucun enregistrement ne correspond aux filtres."
              : canRecords
                ? "Aucun enregistrement. Ajoutez-en un ou importez un fichier de zone."
                : "Aucun enregistrement."
          }
          emptyFiltered="Aucun enregistrement ne correspond aux filtres."
          toolbar={
            <>
              <Select value={typeFilter} onValueChange={(v) => setTypeFilter(v as "all" | RecordType)}>
                <SelectTrigger className="w-40" aria-label="Filtrer par type">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">Tous les types</SelectItem>
                  {recordTypes
                    .filter((t) => presentTypes.has(t))
                    .map((t) => (
                      <SelectItem key={t} value={t}>
                        {t}
                      </SelectItem>
                    ))}
                </SelectContent>
              </Select>
              {perms.allowed("records.write") && (
                <WriteGuard>
                  <Button onClick={() => setEditing({ record: null })} data-shortcut="new" aria-keyshortcuts="n">
                    <Plus /> Ajouter
                  </Button>
                </WriteGuard>
              )}
            </>
          }
        />
      </div>

      <RecordDialog
        zone={z}
        record={editing?.record ?? null}
        open={!!editing}
        onOpenChange={(o) => !o && setEditing(null)}
      />
      {deleting && (
        <ConfirmDialog
          open={!!deleting}
          onOpenChange={(o) => !o && setDeleting(null)}
          title={`Supprimer ${deleting.name} ${deleting.type} ?`}
          description={
            <>
              <span className="font-mono">{deleting.fqdn}</span> → <span className="font-mono">{deleting.value}</span>
            </>
          }
          confirmLabel="Supprimer"
          destructive
          onConfirm={() => remove.mutateAsync(deleting.id ?? "")}
        />
      )}
      <ZoneSettingsDialog zone={z} open={dialog === "settings"} onOpenChange={(o) => setDialog(o ? "settings" : null)} />
      <ZoneImportDialog zone={z} open={dialog === "import"} onOpenChange={(o) => setDialog(o ? "import" : null)} />
      <ZoneDeleteDialog
        zone={z}
        open={dialog === "delete"}
        onOpenChange={(o) => setDialog(o ? "delete" : null)}
        onDeleted={() => {
          setDialog(null)
          navigate("/dns/zones", { replace: true })
        }}
      />
    </>
  )
}
