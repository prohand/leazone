import * as React from "react"
import { Link, useNavigate } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { ShieldCheck } from "lucide-react"
import { dnssecZonesQuery } from "@/api/queries"
import type { DnssecZone } from "@/api/types"
import { DataTable, SortHeader, type ColumnDef } from "@/components/data-table"
import { EmptyState } from "@/components/empty-state"
import { PageHeader } from "@/components/page-header"
import { Badge } from "@/components/ui/badge"
import { DsPendingBadge, SignedBadge } from "./badges"
import { Button } from "@/components/ui/button"
import { useCurrentUser } from "@/hooks/use-session"
import { algorithmLabel, nsecLabel } from "@/lib/dnssec"
import { formatDateTime, formatRelativeShort } from "@/lib/format"
import { t } from "@/lib/i18n"
import { useModules } from "@/lib/modules"
import { can } from "@/lib/permissions"

export default function DnssecPage() {
  const navigate = useNavigate()
  const list = useQuery(dnssecZonesQuery)
  const modules = useModules()
  const user = useCurrentUser()

  const columns = React.useMemo<ColumnDef<DnssecZone>[]>(
    () => [
      {
        accessorKey: "name",
        header: ({ column }) => <SortHeader column={column} title={t("Zone")} />,
        cell: ({ row }) => <span className="font-medium break-all whitespace-normal">{row.original.name}</span>,
      },
      {
        id: "state",
        accessorFn: (z) => (z.enabled ? t("signée") : t("non signée")),
        header: ({ column }) => <SortHeader column={column} title={t("État")} />,
        cell: ({ row }) => (
          <div className="flex flex-wrap items-center gap-1.5">
            <SignedBadge enabled={row.original.enabled} />
            {row.original.enabled && row.original.dsPending && <DsPendingBadge />}
          </div>
        ),
      },
      {
        id: "algorithm",
        accessorFn: (z) => (z.enabled ? algorithmLabel(z.algorithm) : ""),
        header: ({ column }) => <SortHeader column={column} title={t("Algorithme")} />,
        meta: { className: "hidden sm:table-cell" },
        cell: ({ row }) => (row.original.enabled ? algorithmLabel(row.original.algorithm) : <span className="text-muted-foreground">—</span>),
      },
      {
        id: "nsec",
        accessorFn: (z) => (z.enabled && z.nsecMode ? nsecLabel[z.nsecMode] : ""),
        header: ({ column }) => <SortHeader column={column} title={t("Preuve d'absence")} />,
        meta: { className: "hidden sm:table-cell" },
        cell: ({ getValue }) => (getValue() ? <Badge variant="outline">{String(getValue())}</Badge> : <span className="text-muted-foreground">—</span>),
      },
      {
        id: "next",
        accessorFn: (z) => (z.enabled ? (z.nextZskRollover ?? "") : ""),
        enableGlobalFilter: false,
        header: ({ column }) => <SortHeader column={column} title={t("Prochain changement de ZSK")} />,
        meta: { className: "hidden sm:table-cell" },
        cell: ({ row }) =>
          row.original.enabled && row.original.nextZskRollover ? (
            <span title={formatDateTime(row.original.nextZskRollover)}>{formatRelativeShort(row.original.nextZskRollover)}</span>
          ) : (
            <span className="text-muted-foreground">—</span>
          ),
      },
    ],
    [],
  )

  const items = list.data?.items ?? []
  return (
    <>
      <PageHeader
        title="DNSSEC"
        description={t("Signature des zones : les résolveurs qui valident peuvent vérifier que les réponses viennent bien de vous.")}
      />
      <p className="mb-4 text-sm text-muted-foreground">
        {t("Validation des réponses des redirecteurs :")}{" "}
        <span className={modules.dnssecValidation ? "font-medium text-success" : "font-medium"}>
          {modules.dnssecValidation ? t("activée") : t("désactivée")}
        </span>
        {can(user?.role, "admin") && (
          <>
            {" "}
            ·{" "}
            <Link to="/settings?tab=modules" className="text-brand hover:underline">
              {t("Modules")}
            </Link>
          </>
        )}
      </p>
      {!list.isPending && !list.isError && items.length === 0 ? (
        <EmptyState
          icon={ShieldCheck}
          title={t("Aucune zone directe")}
          description={t("DNSSEC signe les zones directes (ex. : maison.lan). Créez-en une d'abord.")}
          action={
            <Button asChild variant="outline">
              <Link to="/dns/zones">{t("Zones DNS")}</Link>
            </Button>
          }
        />
      ) : (
        <DataTable
          columns={columns}
          data={items}
          loading={list.isPending}
          error={list.error}
          onRetry={() => void list.refetch()}
          retrying={list.isFetching}
          getRowId={(z) => z.zoneId ?? z.name ?? ""}
          searchPlaceholder={t("Rechercher une zone…")}
          initialSorting={[{ id: "name", desc: false }]}
          onRowClick={(z) => navigate(`/dnssec/${encodeURIComponent(z.zoneId ?? "")}`)}
        />
      )}
    </>
  )
}
