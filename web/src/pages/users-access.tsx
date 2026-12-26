import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { DataTable, SortHeader, type ColumnDef } from "@/components/data-table"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { useZoneNames } from "@/components/zone-picker"
import { useWritable } from "@/hooks/use-cluster"
import { describeUserAgent, formatDate, formatRelative } from "@/lib/format"
import { t } from "@/lib/i18n"
import { TokenLimits } from "@/pages/account/tokens-tab"

type Access = Awaited<ReturnType<typeof loadAccess>>
type SessionRow = NonNullable<Access["sessions"]>[number]
type TokenRow = NonNullable<Access["tokens"]>[number]

const loadAccess = () => api.get("/access")

/** Every open session and API token, for the administrators. */
export function OpenAccess() {
  const qc = useQueryClient()
  // Tokens are replicated config, sessions are not.
  const { writable } = useWritable()
  const zoneNames = useZoneNames()
  const list = useQuery({ queryKey: qk.access, queryFn: loadAccess })
  const [revoking, setRevoking] = React.useState<{ kind: "session" | "token"; id: string; name: string; user: string } | null>(null)

  const revoke = useMutation({
    mutationFn: (v: { kind: "session" | "token"; id: string }) =>
      v.kind === "session"
        ? api.delete("/access/sessions/{id}", { params: { id: v.id } })
        : api.delete("/access/tokens/{id}", { params: { id: v.id } }),
    onSuccess: () => {
      toast.success(t("Accès retiré."))
      void qc.invalidateQueries({ queryKey: qk.access })
    },
  })

  const tokenColumns = React.useMemo<ColumnDef<TokenRow>[]>(
    () => [
      { accessorKey: "username", header: ({ column }) => <SortHeader column={column} title={t("Compte")} />, cell: ({ row }) => <span className="font-medium">{row.original.username}</span> },
      {
        accessorKey: "name",
        header: ({ column }) => <SortHeader column={column} title={t("Nom")} />,
        cell: ({ row }) => {
          const tok = row.original
          return (
            <div>
              {tok.name} <Badge variant={tok.scope === "write" ? "default" : "secondary"}>{tok.scope === "write" ? t("Lecture et écriture") : t("Lecture")}</Badge>
              {tok.zones && (
                <div className="mt-1 text-xs text-muted-foreground">
                  {t("Zones :")} <span className="font-mono">{zoneNames(tok.zones).join(", ")}</span>
                </div>
              )}
              <TokenLimits token={tok} />
            </div>
          )
        },
      },
      {
        id: "expires",
        accessorFn: (x) => (x.expiresAt ? new Date(x.expiresAt).getTime() : Infinity),
        meta: { className: "hidden md:table-cell" },
        header: ({ column }) => <SortHeader column={column} title={t("Expire le")} />,
        enableGlobalFilter: false,
        cell: ({ row }) => (row.original.expiresAt ? formatDate(row.original.expiresAt) : t("Jamais")),
      },
      {
        id: "used",
        accessorFn: (x) => (x.lastUsedAt ? new Date(x.lastUsedAt).getTime() : 0),
        meta: { className: "hidden sm:table-cell" },
        header: ({ column }) => <SortHeader column={column} title={t("Dernière utilisation")} />,
        enableGlobalFilter: false,
        cell: ({ row }) => formatRelative(row.original.lastUsedAt),
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("Actions")}</span>,
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => (
          <div className="text-right">
            <Button
              variant="outline"
              size="sm"
              disabled={!writable}
              onClick={() => setRevoking({ kind: "token", id: row.original.id ?? "", name: row.original.name ?? "", user: row.original.username ?? "" })}
            >
              {t("Révoquer")}
            </Button>
          </div>
        ),
      },
    ],
    [writable, zoneNames],
  )

  const sessionColumns = React.useMemo<ColumnDef<SessionRow>[]>(
    () => [
      { accessorKey: "username", header: ({ column }) => <SortHeader column={column} title={t("Compte")} />, cell: ({ row }) => <span className="font-medium">{row.original.username}</span> },
      {
        id: "device",
        accessorFn: (x) => describeUserAgent(x.userAgent),
        header: ({ column }) => <SortHeader column={column} title={t("Appareil")} />,
        cell: ({ row }) => (
          <span title={row.original.userAgent}>
            {describeUserAgent(row.original.userAgent)} {row.original.current && <Badge variant="secondary">{t("Cette session")}</Badge>}
          </span>
        ),
      },
      {
        accessorKey: "ip",
        meta: { className: "hidden sm:table-cell" },
        header: ({ column }) => <SortHeader column={column} title={t("Adresse IP")} />,
        cell: ({ row }) => <span className="font-mono text-xs">{row.original.ip}</span>,
      },
      {
        id: "seen",
        accessorFn: (x) => new Date(x.lastSeenAt ?? 0).getTime(),
        meta: { className: "hidden md:table-cell" },
        header: ({ column }) => <SortHeader column={column} title={t("Dernière activité")} />,
        enableGlobalFilter: false,
        cell: ({ row }) => formatRelative(row.original.lastSeenAt),
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("Actions")}</span>,
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) =>
          !row.original.current && (
            <div className="text-right">
              <Button
                variant="outline"
                size="sm"
                onClick={() =>
                  setRevoking({ kind: "session", id: row.original.id ?? "", name: describeUserAgent(row.original.userAgent), user: row.original.username ?? "" })
                }
              >
                {t("Fermer")}
              </Button>
            </div>
          ),
      },
    ],
    [],
  )

  const state = { loading: list.isPending, error: list.error, onRetry: () => void list.refetch(), retrying: list.isFetching }
  return (
    <div className="mt-8 space-y-8" data-testid="open-access">
      <section className="space-y-3">
        <h2 className="text-lg font-semibold">{t("Jetons d'API de tous les comptes")}</h2>
        <DataTable columns={tokenColumns} data={list.data?.tokens ?? []} {...state} getRowId={(x) => x.id ?? ""} searchPlaceholder={t("Rechercher un jeton…")} empty={t("Aucun jeton")} />
      </section>
      <section className="space-y-3">
        <h2 className="text-lg font-semibold">{t("Sessions ouvertes de tous les comptes")}</h2>
        <DataTable columns={sessionColumns} data={list.data?.sessions ?? []} {...state} getRowId={(x) => x.id ?? ""} searchPlaceholder={t("Rechercher une session…")} empty={t("Aucune session.")} />
      </section>
      <ConfirmDialog
        open={!!revoking}
        onOpenChange={(o) => !o && setRevoking(null)}
        title={revoking?.kind === "token" ? t("Révoquer ce jeton ?") : t("Fermer cette session ?")}
        description={
          revoking?.kind === "token"
            ? t("Les scripts qui utilisent « {name} » ne pourront plus accéder à l'API.", { name: revoking.name })
            : t("{user} sera déconnecté de « {name} ». Pour empêcher une nouvelle connexion, désactivez le compte.", { user: revoking?.user ?? "", name: revoking?.name ?? "" })
        }
        confirmLabel={revoking?.kind === "token" ? t("Révoquer") : t("Fermer la session")}
        destructive
        onConfirm={() => revoking && revoke.mutateAsync(revoking)}
      />
    </div>
  )
}
