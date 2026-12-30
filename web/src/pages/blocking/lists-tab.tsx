import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ListPlus, Loader2, Pencil, Plus, RefreshCw, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { blockListsQuery, qk } from "@/api/queries"
import type { BlockList } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { ActionsHeader, DataTable, SortHeader, type ColumnDef } from "@/components/data-table"
import { EmptyState } from "@/components/empty-state"
import { WriteGuard } from "@/components/read-only"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Switch } from "@/components/ui/switch"
import { useUndoToast } from "@/components/undo-toast"
import { safeUrl, usePermissions } from "@/hooks/use-cluster"
import { fmtInt, formatLabel } from "@/lib/blocking"
import { formatDateTime, formatRelative, LOCALE } from "@/lib/format"
import { t } from "@/lib/i18n"
import { serverText } from "@/lib/server-text"
import { ListDialog } from "./list-dialog"

export function ListsTab() {
  const qc = useQueryClient()
  const perms = usePermissions()
  const canEdit = perms.can("config.write")
  const lists = useQuery(blockListsQuery)
  const [editing, setEditing] = React.useState<{ list: BlockList | null } | null>(null)
  const [deleting, setDeleting] = React.useState<BlockList | null>(null)
  const items = lists.data?.items ?? []

  const refreshAll = () => {
    void qc.invalidateQueries({ queryKey: qk.blockLists })
    void qc.invalidateQueries({ queryKey: qk.blockingStatus })
  }

  const toggle = useMutation({
    mutationFn: (v: { l: BlockList; enabled: boolean }) =>
      api.put("/blocking/lists/{id}", {
        params: { id: v.l.id ?? "" },
        body: { name: v.l.name, url: v.l.url, format: v.l.format ?? "auto", enabled: v.enabled },
      }),
    onSuccess: (_r, v) => toast.success(v.enabled ? t("Liste activée.") : t("Liste désactivée.")),
    onSettled: refreshAll,
  })
  const undoToast = useUndoToast()
  const remove = useMutation({
    mutationFn: (id: string) => api.deleteTracked("/blocking/lists/{id}", { params: { id } }),
    onSuccess: (entry) => {
      undoToast(t("Liste supprimée."), entry)
      refreshAll()
    },
  })
  const refresh = useMutation({
    mutationFn: () => api.post("/blocking/refresh"),
    onSuccess: (r) => {
      if (r?.items) qc.setQueryData(qk.blockLists, r)
      void qc.invalidateQueries({ queryKey: qk.blockingStatus })
      const failed = (r?.items ?? []).filter((l) => l.enabled !== false && l.error).length
      if (failed) toast.warning(t("Listes mises à jour, {n} en erreur.", { n: failed }))
      else toast.success(t("Listes mises à jour."))
    },
  })

  const columns = React.useMemo<ColumnDef<BlockList>[]>(
    () => [
      {
        id: "name",
        accessorFn: (l) => `${l.name} ${l.url}`,
        header: ({ column }) => <SortHeader column={column} title={t("Nom")} />,
        sortFn: (a, b) => a.original.name.localeCompare(b.original.name, LOCALE),
        cell: ({ row }) => (
          <div className="min-w-0 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium">{row.original.name}</span>
              {row.original.enabled === false && <Badge variant="outline">{t("désactivée")}</Badge>}
            </div>
            <a
              href={safeUrl(row.original.url) || undefined}
              target="_blank"
              rel="noopener noreferrer"
              className="block max-w-[18rem] truncate font-mono text-xs text-muted-foreground hover:underline sm:max-w-[26rem]"
              title={row.original.url}
            >
              {row.original.url}
            </a>
          </div>
        ),
      },
      {
        id: "format",
        accessorFn: (l) => formatLabel[l.format ?? "auto"],
        header: ({ column }) => <SortHeader column={column} title={t("Format")} />,
        cell: ({ getValue }) => <Badge variant="outline">{String(getValue())}</Badge>,
      },
      {
        id: "entries",
        accessorFn: (l) => l.entries ?? 0,
        enableGlobalFilter: false,
        header: ({ column }) => <SortHeader column={column} title={t("Domaines")} />,
        cell: ({ row }) => <span className="tabular-nums">{row.original.fetchedAt ? fmtInt.format(row.original.entries ?? 0) : "—"}</span>,
      },
      {
        id: "fetchedAt",
        accessorFn: (l) => l.fetchedAt ?? "",
        enableGlobalFilter: false,
        header: ({ column }) => <SortHeader column={column} title={t("Téléchargée")} />,
        cell: ({ row }) => {
          const l = row.original
          return (
            <div className="max-w-[16rem] space-y-0.5">
              <span className="text-sm" title={l.fetchedAt ? formatDateTime(l.fetchedAt) : undefined}>
                {l.fetchedAt ? formatRelative(l.fetchedAt) : l.error ? t("jamais") : t("en attente…")}
              </span>
              {l.error && (
                <p className="text-xs whitespace-normal text-destructive" data-testid="list-error">
                  {serverText(l.error)}
                </p>
              )}
            </div>
          )
        },
      },
      {
        id: "actions",
        header: () => <ActionsHeader />,
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => {
          const l = row.original
          if (!canEdit) return null
          return (
            <div className="flex items-center justify-end gap-1">
              <Switch
                className="mr-2"
                checked={l.enabled !== false}
                disabled={toggle.isPending}
                onCheckedChange={(v) => toggle.mutate({ l, enabled: v })}
                aria-label={l.enabled === false ? t("Activer {name}", { name: l.name }) : t("Désactiver {name}", { name: l.name })}
              />
              <Button variant="ghost" size="icon-sm" aria-label={t("Modifier {name}", { name: l.name })} onClick={() => setEditing({ list: l })}>
                <Pencil />
              </Button>
              <Button
                variant="ghost"
                size="icon-sm"
                className="text-muted-foreground hover:text-destructive"
                aria-label={t("Supprimer {name}", { name: l.name })}
                onClick={() => setDeleting(l)}
              >
                <Trash2 />
              </Button>
            </div>
          )
        },
      },
    ],
    [canEdit, toggle.isPending, toggle.mutate],
  )

  const addButton = perms.allowed("config.write") && (
    <WriteGuard>
      <Button onClick={() => setEditing({ list: null })} data-shortcut="new" aria-keyshortcuts="n">
        <Plus /> {t("Ajouter une liste")}
      </Button>
    </WriteGuard>
  )

  return (
    <div className="space-y-3">
      {!lists.isPending && !lists.isError && items.length === 0 ? (
        <EmptyState
          icon={ListPlus}
          title={t("Aucune liste")}
          description={t("Abonnez-vous à une liste publique (StevenBlack, OISD, HaGeZi…) pour commencer à bloquer.")}
          action={addButton}
          className="py-10"
        />
      ) : (
        <DataTable
          columns={columns}
          data={items}
          loading={lists.isPending}
          error={lists.error}
          onRetry={() => void lists.refetch()}
          retrying={lists.isFetching}
          getRowId={(l) => l.id ?? l.url}
          searchPlaceholder={t("Rechercher une liste…")}
          initialSorting={[{ id: "name", desc: false }]}
          toolbar={
            <>
              {perms.allowed("blocking.refresh") && (
                <Button variant="outline" onClick={() => refresh.mutate()} disabled={refresh.isPending}>
                  {refresh.isPending ? <Loader2 className="animate-spin" /> : <RefreshCw />} {t("Mettre à jour maintenant")}
                </Button>
              )}
              {addButton}
            </>
          }
        />
      )}
      <ListDialog open={!!editing} onOpenChange={(o) => !o && setEditing(null)} list={editing?.list ?? null} existing={items} />
      {deleting && (
        <ConfirmDialog
          open={!!deleting}
          onOpenChange={(o) => !o && setDeleting(null)}
          title={t("Supprimer la liste « {name} » ?", { name: deleting.name })}
          description={t("Ses domaines ne seront plus bloqués. Vous pourrez la rajouter plus tard.")}
          confirmLabel={t("Supprimer")}
          destructive
          onConfirm={() => remove.mutateAsync(deleting.id ?? "")}
        />
      )}
    </div>
  )
}
