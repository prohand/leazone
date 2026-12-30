import * as React from "react"
import { Link, useNavigate, useParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ArrowLeft, Copy, Download, Globe, Lock, Pencil, Plus, Settings2, ShieldCheck, Trash2, Upload } from "lucide-react"
import { api, isApiError, ProblemType } from "@/api/client"
import { dnsViewsQuery, qk, recordsQuery, zoneQuery } from "@/api/queries"
import type { DnsRecord, RecordType } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { BulkDeleteButton } from "@/components/bulk-delete"
import { ActionsHeader, DataTable, SortHeader, type ColumnDef, type SortingFn } from "@/components/data-table"
import { EmptyState } from "@/components/empty-state"
import { BlockSpinner } from "@/components/spinner"
import { RecordTypeBadge } from "@/components/record-type-badge"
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
import { ZoneTransferDialog } from "./zone-transfer-dialog"
import { ZoneKindBadge } from "./zones"
import { LOCALE } from "@/lib/format"

// "@" first, then natural order (host2 before host10).
const nameSort: SortingFn<DnsRecord> = (a, b) => {
  const x = a.original.name ?? ""
  const y = b.original.name ?? ""
  if (x === "@" || y === "@") return x === y ? 0 : x === "@" ? -1 : 1
  return x.localeCompare(y, LOCALE, { numeric: true })
}

type Dialog = "settings" | "transfer" | "import" | "delete" | null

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
      undoToast(t("Enregistrement supprimé."), entry)
      refresh()
    },
  })

  const exportZone = async () => {
    setExporting(true)
    try {
      const text = await api.get("/dns/zones/{id}/export", { params: { id } })
      downloadText(`${(zone.data?.name ?? "zone").replace(/\.$/, "").replaceAll("/", "-")}.zone`, typeof text === "string" ? text : "")
    } catch (e) {
      toastError(e, t("Export impossible"))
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
        header: ({ column }) => <SortHeader column={column} title={t("Nom")} />,
        // Long names are cut (full name in the title); on narrow screens the value goes under the name.
        cell: ({ row }) => (
          <>
            <span
              className="block max-w-[7.25rem] truncate @sm:max-w-[9rem] font-medium @md:max-w-[12rem] @3xl:max-w-[16rem] @5xl:max-w-[18rem]"
              title={row.original.fqdn ?? row.original.name}
            >
              {row.original.name}
            </span>
            <span className="block max-w-[7.25rem] truncate @sm:max-w-[9rem] font-mono text-xs text-muted-foreground @md:max-w-[12rem] @xl:hidden" title={row.original.value}>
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
          <RecordTypeBadge type={row.original.type} />
        ),
      },
      {
        accessorKey: "value",
        header: ({ column }) => <SortHeader column={column} title={t("Valeur")} />,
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
            <span className="text-muted-foreground">{t("défaut")}</span>
          ) : (
            <span className="tabular-nums" title={humanDuration(row.original.ttl)}>
              {row.original.ttl}
            </span>
          ),
      },
      {
        id: "source",
        accessorFn: (r) => (r.source === "dhcp" ? "DHCP" : t("manuel")),
        header: ({ column }) => <SortHeader column={column} title="Source" />,
        meta: { className: "hidden @4xl:table-cell" },
        cell: ({ row }) =>
          row.original.source === "dhcp" ? (
            <Badge variant="secondary">DHCP</Badge>
          ) : (
            <span className="text-xs text-muted-foreground">{t("manuel")}</span>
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
                      <Lock className="size-3.5" aria-label={t("Lecture seule")} />
                    </span>
                  </TooltipTrigger>
                  <TooltipContent>{t("Créé par le DHCP : lecture seule")}</TooltipContent>
                </Tooltip>
              </div>
            )
          if (!canRecords) return null
          return (
            <div className="flex justify-end gap-1">
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label={t("Modifier {name}", { name: `${r.name} ${r.type}` })}
                onClick={() => setEditing({ record: r })}
              >
                <Pencil />
              </Button>
              <Button
                variant="ghost"
                size="icon-sm"
                className="text-muted-foreground hover:text-destructive"
                aria-label={t("Supprimer {name}", { name: `${r.name} ${r.type}` })}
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
  // A failed refresh keeps the page (and an open form) as long as the zone is known.
  const notFound = isApiError(zone.error, ProblemType.notFound)
  if (!zone.data || notFound) {
    return (
      <EmptyState
        icon={Globe}
        title={notFound ? t("Zone introuvable") : t("Erreur")}
        description={notFound ? t("Elle a peut-être été supprimée.") : errorMessage(zone.error)}
        action={
          <Button asChild variant="outline">
            <Link to="/dns/zones">
              <ArrowLeft /> {t("Retour aux zones")}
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
        <ArrowLeft className="size-4" /> {t("Zones DNS")}
      </Link>
      <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0 space-y-1.5">
          <h1 className="truncate text-2xl font-semibold tracking-tight">{z.name}</h1>
          <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
            <ZoneKindBadge kind={z.kind} />
            {z.auto && <Badge variant="outline">auto</Badge>}
            {dnssec?.enabled && (
              <Badge asChild variant="outline" className="border-success/40 text-success">
                <Link to={`/dnssec/${encodeURIComponent(id)}`} title={t("Zone signée : voir les clés et le DS")} data-testid="zone-dnssec-badge">
                  <ShieldCheck /> DNSSEC
                </Link>
              </Badge>
            )}
            <span>
              {t("série")} <span className="font-mono">{z.serial ?? "—"}</span>
            </span>
            <span aria-hidden>·</span>
            <span>{t("TTL par défaut {d}", { d: z.ttl !== undefined ? humanDuration(z.ttl) : "—" })}</span>
            {!!(z.transfer?.networks?.length || z.transfer?.keys?.length) && (
              <Badge variant="outline" title={t("D'autres serveurs DNS peuvent copier cette zone")}>
                {t("copie autorisée")}
              </Badge>
            )}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" onClick={exportZone} disabled={exporting}>
            <Download /> {t("Exporter")}
          </Button>
          {perms.allowed("records.write") && (
            <WriteGuard>
              <Button variant="outline" onClick={() => setDialog("import")}>
                <Upload /> {t("Importer")}
              </Button>
            </WriteGuard>
          )}
          {perms.allowed("config.write") && (
            <WriteGuard className="flex-wrap gap-2">
              <Button variant="outline" onClick={() => setDialog("settings")}>
                <Settings2 /> {t("Paramètres")}
              </Button>
              <Button variant="outline" onClick={() => setDialog("transfer")}>
                <Copy /> {t("Transferts")}
              </Button>
              <Button
                variant="outline"
                className="text-destructive hover:text-destructive"
                onClick={() => setDialog("delete")}
              >
                <Trash2 /> {t("Supprimer la zone")}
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
              title={(n) => t(n > 1 ? "Supprimer {n} enregistrements ?" : "Supprimer {n} enregistrement ?", { n })}
              description={t("Les noms ne répondront plus. Les enregistrements créés par le DHCP ne sont pas concernés.")}
              remove={(r) => deleteRecord(r.id ?? "")}
              summary={(n) => t(n > 1 ? "{n} enregistrements supprimés." : "{n} enregistrement supprimé.", { n })}
              onSettled={refresh}
              clear={clear}
            />
          )}
          getRowId={(r) => r.id ?? `${r.name}-${r.type}-${r.value}`}
          searchPlaceholder={t("Rechercher un nom, une valeur…")}
          initialSorting={[{ id: "name", desc: false }]}
          empty={
            typeFilter !== "all"
              ? t("Aucun enregistrement ne correspond aux filtres.")
              : canRecords
                ? t("Aucun enregistrement. Ajoutez-en un ou importez un fichier de zone.")
                : t("Aucun enregistrement.")
          }
          emptyFiltered={t("Aucun enregistrement ne correspond aux filtres.")}
          toolbar={
            <>
              <Select value={typeFilter} onValueChange={(v) => setTypeFilter(v as "all" | RecordType)}>
                <SelectTrigger className="w-40" aria-label={t("Filtrer par type")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("Tous les types")}</SelectItem>
                  {recordTypes
                    .filter((x) => presentTypes.has(x))
                    .map((x) => (
                      <SelectItem key={x} value={x}>
                        {x}
                      </SelectItem>
                    ))}
                </SelectContent>
              </Select>
              {perms.allowed("records.write") && (
                <WriteGuard>
                  <Button onClick={() => setEditing({ record: null })} data-shortcut="new" aria-keyshortcuts="n">
                    <Plus /> {t("Ajouter")}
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
          title={t("Supprimer {name} ?", { name: `${deleting.name} ${deleting.type}` })}
          description={
            <>
              <span className="font-mono">{deleting.fqdn}</span> → <span className="font-mono">{deleting.value}</span>
            </>
          }
          confirmLabel={t("Supprimer")}
          destructive
          onConfirm={() => remove.mutateAsync(deleting.id ?? "")}
        />
      )}
      <ZoneSettingsDialog zone={z} open={dialog === "settings"} onOpenChange={(o) => setDialog(o ? "settings" : null)} />
      <ZoneTransferDialog zone={z} open={dialog === "transfer"} onOpenChange={(o) => setDialog(o ? "transfer" : null)} />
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
