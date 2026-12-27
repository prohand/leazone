import * as React from "react"
import { Link, useNavigate, useParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ArrowLeft, Globe, KeyRound, RefreshCw, Settings2, ShieldCheck, Trash2, TriangleAlert } from "lucide-react"
import { toast } from "sonner"
import { api, isApiError, ProblemType } from "@/api/client"
import { qk, secondaryRecordsQuery, secondaryZoneQuery } from "@/api/queries"
import type { SecondaryRecord } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { DataTable, SortHeader, type ColumnDef } from "@/components/data-table"
import { EmptyState } from "@/components/empty-state"
import { WriteGuard } from "@/components/read-only"
import { useUndoToast } from "@/components/undo-toast"
import { BlockSpinner } from "@/components/spinner"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { RecordTypeBadge } from "@/components/record-type-badge"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { usePermissions } from "@/hooks/use-cluster"
import { useDebounced } from "@/hooks/use-debounced"
import { humanDuration } from "@/lib/dns"
import { errorMessage } from "@/lib/errors"
import { formatDateTime, formatRelative } from "@/lib/format"
import { t } from "@/lib/i18n"
import { cn } from "@/lib/utils"
import { serverText } from "@/lib/server-text"
import { SecondaryZoneDialog } from "./secondary-dialog"
import { secondaryHelp, SecondaryStateBadge } from "./secondary-state"
import { ZoneKindBadge } from "./zones"

const columns: ColumnDef<SecondaryRecord>[] = [
  {
    id: "name",
    accessorFn: (r) => `${r.name ?? ""} ${r.fqdn ?? ""}`,
    header: ({ column }) => <SortHeader column={column} title={t("Nom")} />,
    cell: ({ row }) => (
      <>
        <span className="block max-w-[11rem] truncate font-medium @3xl:max-w-[18rem]" title={row.original.fqdn}>
          {row.original.name}
        </span>
        <span className="block max-w-[11rem] truncate font-mono text-xs text-muted-foreground @xl:hidden" title={row.original.value}>
          {row.original.value}
        </span>
      </>
    ),
  },
  {
    accessorKey: "type",
    header: ({ column }) => <SortHeader column={column} title={t("Type")} />,
    cell: ({ row }) => (
      <RecordTypeBadge type={row.original.type} />
    ),
  },
  {
    accessorKey: "value",
    header: ({ column }) => <SortHeader column={column} title={t("Valeur")} />,
    meta: { className: "hidden @xl:table-cell" },
    cell: ({ row }) => (
      <span className="block max-w-[14rem] truncate font-mono text-xs @5xl:max-w-[30rem]" title={row.original.value}>
        {row.original.value}
      </span>
    ),
  },
  {
    accessorKey: "ttl",
    header: ({ column }) => <SortHeader column={column} title="TTL" />,
    enableGlobalFilter: false,
    meta: { className: "hidden @4xl:table-cell" },
    cell: ({ row }) => (
      <span className="tabular-nums" title={humanDuration(row.original.ttl ?? 0)}>
        {row.original.ttl}
      </span>
    ),
  },
]

/** A zone copied from another DNS server: state of the copy and its records, read-only. */
export default function SecondaryZonePage() {
  const { id = "" } = useParams()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const perms = usePermissions()
  const zone = useQuery(secondaryZoneQuery(id))
  const [search, setSearch] = React.useState("")
  const asked = useDebounced(search.trim())
  const records = useQuery(secondaryRecordsQuery(id, asked))
  const [editing, setEditing] = React.useState(false)
  const [deleting, setDeleting] = React.useState(false)

  // A new copy: read its records.
  const copiedAt = zone.data?.status?.transferredAt
  React.useEffect(() => {
    if (copiedAt) void qc.invalidateQueries({ queryKey: [...qk.secondaryZone(id), "records"] })
  }, [copiedAt, id, qc])

  const refresh = useMutation({
    mutationFn: () => api.post("/dns/secondary-zones/{id}/refresh", { params: { id } }),
    onSuccess: (z) => {
      qc.setQueryData(qk.secondaryZone(id), z)
      void qc.invalidateQueries({ queryKey: qk.secondaryZones, exact: true })
      if (z.status?.error) toast.error(t("Copie impossible : {e}", { e: serverText(z.status.error) }))
      else if (z.status?.refreshing) toast.info(t("La copie est longue : elle continue."))
      else toast.success(t("Zone copiée."))
    },
  })
  const undoToast = useUndoToast()
  const remove = useMutation({
    mutationFn: () => api.deleteTracked("/dns/secondary-zones/{id}", { params: { id } }),
    onSuccess: (entry) => {
      void qc.invalidateQueries({ queryKey: qk.secondaryZones, exact: true })
      undoToast(t("Zone secondaire supprimée."), entry)
      navigate("/dns/zones", { replace: true })
    },
  })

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
  const s = z.status
  const busy = refresh.isPending || !!s?.refreshing
  const items = records.data?.items ?? []
  const total = records.data?.total ?? 0
  const when = (v?: string | null) => (v ? <span title={formatDateTime(v)}>{formatRelative(v)}</span> : "—")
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
            <Badge variant="outline">{t("secondaire")}</Badge>
            <SecondaryStateBadge status={s} />
            {s?.signed && (
              <Badge variant="outline" className="border-success/40 text-success" title={t("Copiée avec les signatures du primaire")}>
                <ShieldCheck /> DNSSEC
              </Badge>
            )}
            {z.tsigKeyId && (
              <Badge variant="outline" title={t("Les copies sont signées avec une clé TSIG")}>
                <KeyRound /> TSIG
              </Badge>
            )}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {perms.allowed("records.write") && (
            <Button variant="outline" onClick={() => refresh.mutate()} disabled={busy}>
              <RefreshCw className={cn(busy && "animate-spin")} /> {t("Rafraîchir")}
            </Button>
          )}
          {perms.allowed("config.write") && (
            <WriteGuard className="flex-wrap gap-2">
              <Button variant="outline" onClick={() => setEditing(true)}>
                <Settings2 /> {t("Modifier")}
              </Button>
              <Button variant="outline" className="text-destructive hover:text-destructive" onClick={() => setDeleting(true)}>
                <Trash2 /> {t("Supprimer")}
              </Button>
            </WriteGuard>
          )}
        </div>
      </div>

      {s?.state !== "ok" && (s?.error || s?.state === "expired") && (
        <Alert variant={s.state === "late" ? "default" : "destructive"} className="mb-4">
          <TriangleAlert />
          <AlertTitle>{secondaryHelp(s.state)}</AlertTitle>
          {s.error && <AlertDescription className="break-words">{serverText(s.error)}</AlertDescription>}
        </Alert>
      )}

      <dl className="mb-6 grid gap-x-6 gap-y-3 rounded-lg border p-4 text-sm sm:grid-cols-2 lg:grid-cols-3">
        {(
          [
            [t("Serveurs primaires"), <span className="font-mono text-xs break-all">{(z.primaries ?? []).join(", ")}</span>],
            [t("Numéro de série"), <span className="font-mono">{s?.serial || "—"}</span>],
            [t("Dernière copie"), when(s?.transferredAt)],
            [t("Dernière vérification réussie"), when(s?.checkedAt)],
            [t("Prochaine vérification"), busy ? t("en cours…") : when(s?.nextCheckAt)],
            [t("Servie sans nouvelles jusqu'au"), s?.expiresAt ? formatDateTime(s.expiresAt) : "—"],
          ] as [string, React.ReactNode][]
        ).map(([k, v]) => (
          <div key={k} className="min-w-0">
            <dt className="text-xs text-muted-foreground">{k}</dt>
            <dd>{v}</dd>
          </div>
        ))}
      </dl>

      <p className="mb-3 text-sm text-muted-foreground">
        {t("Lecture seule : ces enregistrements se modifient sur le serveur primaire.")}
        {total > items.length && " " + t("{n} premiers affichés sur {total} : utilisez la recherche.", { n: items.length, total })}
      </p>
      <div className="@container">
        <DataTable
          columns={columns}
          data={items}
          loading={records.isPending}
          error={records.error}
          onRetry={() => void records.refetch()}
          retrying={records.isFetching}
          getRowId={(r) => `${r.fqdn} ${r.type} ${r.value}`}
          searchPlaceholder={t("Rechercher un nom, une valeur…")}
          search={search}
          onSearchChange={setSearch}
          empty={s?.state === "empty" ? t("La zone n'a pas encore été copiée.") : t("Aucun enregistrement.")}
          emptyFiltered={t("Aucun enregistrement ne correspond à la recherche.")}
        />
      </div>

      <SecondaryZoneDialog
        zone={z}
        open={editing}
        onOpenChange={setEditing}
        onSaved={() => setEditing(false)}
      />
      <ConfirmDialog
        open={deleting}
        onOpenChange={setDeleting}
        title={t("Supprimer la zone secondaire {name} ?", { name: z.name ?? "" })}
        description={t("Leazone ne répondra plus pour cette zone. Rien ne change sur le serveur primaire.")}
        confirmLabel={t("Supprimer")}
        destructive
        onConfirm={() => remove.mutateAsync()}
      />
    </>
  )
}
