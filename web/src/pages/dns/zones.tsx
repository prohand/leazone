import * as React from "react"
import { useNavigate, useSearchParams } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { Copy, Globe, Plus, SearchCheck } from "lucide-react"
import { secondaryZonesQuery, zonesQuery } from "@/api/queries"
import type { SecondaryZone, Zone } from "@/api/types"
import { DataTable, SortHeader, type ColumnDef } from "@/components/data-table"
import { useDnsLookup } from "@/components/dns-lookup"
import { EmptyState } from "@/components/empty-state"
import { PageHeader } from "@/components/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { WriteGuard } from "@/components/read-only"
import { usePermissions } from "@/hooks/use-cluster"
import { formatDateTime, formatRelative } from "@/lib/format"
import { t, tr } from "@/lib/i18n"
import { CacheFlushPopover } from "./cache-flush"
import { SecondaryZoneDialog } from "./secondary-dialog"
import { SecondaryStateBadge } from "./secondary-state"
import { ZoneCreateDialog } from "./zone-dialogs"

export function ZoneKindBadge({ kind }: { kind?: Zone["kind"] }) {
  return kind === "reverse" ? <Badge variant="secondary">{t("inverse")}</Badge> : <Badge variant="outline">{tr("direct", "forward")}</Badge>
}

/** Line of the list: a zone of this server, or the copy of a zone of another one. */
type Row = Pick<Zone, "id" | "name" | "kind" | "auto" | "recordCount" | "serial" | "updatedAt"> & { copy?: SecondaryZone }

const copyRow = (z: SecondaryZone): Row => ({
  id: z.id,
  name: z.name,
  kind: z.kind,
  recordCount: z.status?.records,
  serial: z.status?.serial || undefined,
  updatedAt: z.status?.transferredAt ?? undefined,
  copy: z,
})

const zonePath = (z: Row) => `${z.copy ? "/dns/zones/secondary" : "/dns/zones"}/${encodeURIComponent(z.id ?? "")}`

export default function ZonesPage() {
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const perms = usePermissions()
  const canConfig = perms.can("config.write")
  const { openLookup } = useDnsLookup()
  const list = useQuery(zonesQuery)
  const copies = useQuery(secondaryZonesQuery)
  const [kind, setKind] = React.useState<"all" | "primary" | "reverse" | "secondary">("all")
  const [copying, setCopying] = React.useState(false)
  const [creating, setCreating] = React.useState(false)

  // ⌘K "Nouvelle zone DNS" lands here with ?new=1.
  React.useEffect(() => {
    if (params.get("new") === "1") {
      if (canConfig) setCreating(true)
      setParams({}, { replace: true })
    }
  }, [params, setParams, canConfig])

  const columns = React.useMemo<ColumnDef<Row>[]>(
    () => [
      {
        accessorKey: "name",
        header: ({ column }) => <SortHeader column={column} title={t("Nom")} />,
        cell: ({ row }) => (
          <span className="block max-w-[10rem] truncate font-medium sm:max-w-none" title={row.original.name}>
            {row.original.name}
          </span>
        ),
      },
      {
        id: "kind",
        accessorFn: (z) => (z.kind === "reverse" ? t("inverse") : tr("direct", "forward")) + (z.copy ? " " + t("secondaire") : ""),
        header: ({ column }) => <SortHeader column={column} title="Type" />,
        cell: ({ row }) => (
          <div className="flex flex-wrap items-center gap-1.5">
            <ZoneKindBadge kind={row.original.kind} />
            {row.original.copy && (
              <Badge variant="outline" title={t("Copie d'une zone d'un autre serveur DNS, en lecture seule")}>
                {t("secondaire")}
              </Badge>
            )}
            {row.original.copy && row.original.copy.status?.state !== "ok" && <SecondaryStateBadge status={row.original.copy.status} />}
            {row.original.auto && (
              <Badge variant="outline" className="text-muted-foreground" title={t("Créée à partir d'une étendue DHCP")}>
                auto
              </Badge>
            )}
          </div>
        ),
      },
      {
        accessorKey: "recordCount",
        header: ({ column }) => <SortHeader column={column} title={t("Enregistrements")} />,
        enableGlobalFilter: false,
        meta: { className: "hidden sm:table-cell" },
        cell: ({ row }) => <span className="tabular-nums">{row.original.recordCount ?? 0}</span>,
      },
      {
        accessorKey: "serial",
        header: ({ column }) => <SortHeader column={column} title={t("Série")} />,
        enableGlobalFilter: false,
        meta: { className: "hidden sm:table-cell" },
        cell: ({ row }) => <span className="font-mono text-xs text-muted-foreground">{row.original.serial ?? "—"}</span>,
      },
      {
        id: "updatedAt",
        accessorFn: (z) => (z.updatedAt ? new Date(z.updatedAt).getTime() : 0),
        header: ({ column }) => <SortHeader column={column} title={t("Modifiée")} />,
        enableGlobalFilter: false,
        meta: { className: "hidden sm:table-cell" },
        cell: ({ row }) => (
          <span className="text-muted-foreground" title={formatDateTime(row.original.updatedAt)}>
            {formatRelative(row.original.updatedAt)}
          </span>
        ),
      },
    ],
    [],
  )

  const own = list.data?.items
  const copied = copies.data?.items
  const all = React.useMemo<Row[]>(() => [...(own ?? []), ...(copied ?? []).map(copyRow)], [own, copied])
  const data = React.useMemo(
    () => all.filter((z) => kind === "all" || (kind === "secondary" ? !!z.copy : (z.kind ?? "primary") === kind)),
    [all, kind],
  )
  const empty = !list.isPending && !list.isError && !copies.isPending && !copies.isError && all.length === 0

  return (
    <>
      <PageHeader
        title={t("Zones DNS")}
        description={t("Domaines que Leazone sert lui-même. Les autres noms partent vers les redirecteurs.")}
        actions={
          <div className="flex flex-wrap items-center gap-2 xl:flex-nowrap">
            <Button variant="outline" onClick={() => openLookup()}>
              <SearchCheck /> {t("Tester une résolution")}
            </Button>
            {perms.can("cache.flush") && <CacheFlushPopover />}
            {perms.allowed("config.write") && (
              <WriteGuard className="gap-2">
                <Button variant="outline" onClick={() => setCopying(true)}>
                  <Copy /> {t("Zone secondaire")}
                </Button>
                <Button onClick={() => setCreating(true)} data-shortcut="new" aria-keyshortcuts="n">
                  <Plus /> {t("Nouvelle zone")}
                </Button>
              </WriteGuard>
            )}
          </div>
        }
      />
      {empty ? (
        <EmptyState
          icon={Globe}
          title={t("Aucune zone")}
          description={t("Créez une zone (ex. : maison.lan) pour donner des noms aux appareils de votre réseau.")}
          action={
            canConfig && (
              <Button onClick={() => setCreating(true)}>
                <Plus /> {t("Nouvelle zone")}
              </Button>
            )
          }
        />
      ) : (
        <DataTable
          columns={columns}
          data={data}
          loading={list.isPending}
          error={list.error ?? copies.error}
          onRetry={() => {
            void list.refetch()
            void copies.refetch()
          }}
          retrying={list.isFetching || copies.isFetching}
          getRowId={(z) => z.id ?? z.name ?? ""}
          searchPlaceholder={t("Rechercher une zone…")}
          initialSorting={[{ id: "name", desc: false }]}
          empty={t("Aucune zone de ce type.")}
          onRowClick={(z) => z.id && navigate(zonePath(z))}
          toolbar={
            <Select value={kind} onValueChange={(v) => setKind(v as typeof kind)}>
              <SelectTrigger className="w-40" aria-label={t("Filtrer par type")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t("Toutes les zones")}</SelectItem>
                <SelectItem value="primary">{t("Directes")}</SelectItem>
                <SelectItem value="reverse">{t("Inverses")}</SelectItem>
                <SelectItem value="secondary">{t("Secondaires")}</SelectItem>
              </SelectContent>
            </Select>
          }
        />
      )}
      <SecondaryZoneDialog
        zone={null}
        open={copying}
        onOpenChange={setCopying}
        onSaved={(z) => {
          setCopying(false)
          if (z.id) navigate(`/dns/zones/secondary/${encodeURIComponent(z.id)}`)
        }}
      />
      <ZoneCreateDialog
        open={creating}
        onOpenChange={setCreating}
        onCreated={(z) => {
          setCreating(false)
          if (z.id) navigate(`/dns/zones/${encodeURIComponent(z.id)}`)
        }}
      />
    </>
  )
}
