import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ChevronRight, ListRestart, ListX, RotateCcw, TriangleAlert, X } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { clusterConflictsQuery, qk } from "@/api/queries"
import type { Conflict } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { BlockSpinner } from "@/components/spinner"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { LoadError } from "@/components/form-field"
import { formatDateTime } from "@/lib/format"
import { t } from "@/lib/i18n"
import { serverText } from "@/lib/server-text"
import { cn } from "@/lib/utils"

const opLabel: Record<string, string> = { upsert: t("ajout / modification"), delete: t("suppression") }
const statusLabel: Record<string, { label: string; className: string }> = {
  pending: { label: t("en attente"), className: "border-warning/50 text-warning" },
  reapplied: { label: t("réappliquée"), className: "border-success/40 text-success" },
  dismissed: { label: t("ignorée"), className: "text-muted-foreground" },
}

function pretty(row?: string): string {
  if (!row) return ""
  try {
    // The server hides the secrets of the row: a fixed text, the only one that is not data.
    return JSON.stringify(JSON.parse(row), (_, v: unknown) => (v === "(masqué)" ? serverText("(masqué)") : v), 2)
  } catch {
    return row
  }
}

type Pending = { kind: "reapply" | "dismiss"; c: Conflict } | { kind: "dismiss-all" | "reapply-all" } | null

/** Changes lost by this node as a former primary (never applied automatically). */
export function ConflictsCard({ pending, isAdmin, onClose }: { pending: number; isAdmin: boolean; onClose?: () => void }) {
  const qc = useQueryClient()
  const list = useQuery({ ...clusterConflictsQuery, enabled: isAdmin, refetchInterval: 10_000 })
  const [open, setOpen] = React.useState<Record<string, boolean>>({})
  const [confirm, setConfirm] = React.useState<Pending>(null)

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: qk.clusterConflicts })
    void qc.invalidateQueries({ queryKey: qk.cluster, exact: true })
  }
  const reapply = useMutation({
    mutationFn: (id: string) => api.post("/cluster/conflicts/{id}/reapply", { params: { id } }),
    onSuccess: (v) => {
      if (v) qc.setQueryData(qk.cluster, v)
      refresh()
      toast.success(t("Modification réappliquée sur le primaire."))
    },
  })
  const dismiss = useMutation({
    mutationFn: (id: string) => api.delete("/cluster/conflicts/{id}", { params: { id } }),
    onSuccess: () => {
      refresh()
      toast.success(t("Conflit ignoré."))
    },
  })

  const dismissAll = useMutation({
    mutationFn: () => api.delete("/cluster/conflicts"),
    onSuccess: (v) => {
      refresh()
      const n = v?.dismissed ?? 0
      toast.success(n > 1 ? t("{n} conflits ignorés.", { n }) : n === 1 ? t("1 conflit ignoré.") : t("Aucun conflit en attente."))
    },
  })

  const reapplyAll = useMutation({
    mutationFn: () => api.post("/cluster/conflicts/reapply"),
    onSuccess: (v) => {
      refresh()
      const n = v?.reapplied ?? 0
      toast.success(
        n > 1 ? t("{n} modifications réappliquées sur le primaire.", { n }) : n === 1 ? t("1 modification réappliquée sur le primaire.") : v?.left ? t("Aucune modification réappliquée.") : t("Aucun conflit en attente."),
        v?.left ? { description: t("Les changements d'accès restent en attente : refaites-les à la main s'ils sont toujours voulus.") } : undefined,
      )
    },
  })

  const items = list.data?.items ?? []
  const pendingItems = items.filter((c) => c.status === "pending").length
  return (
    <Card className="gap-3 border-warning/50" data-testid="conflicts-card">
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3 sm:flex-nowrap">
        <div className="space-y-1.5">
          <CardTitle className="flex items-center gap-2">
            <TriangleAlert className="size-4 text-warning" />
            {t("Conflits")}
            {pending > 0 && (
              <Badge variant="outline" className="border-warning/50 text-warning">
                {t("{n} en attente", { n: pending })}
              </Badge>
            )}
          </CardTitle>
          <CardDescription>
            {t("Modifications faites sur ce nœud pendant qu'il était primaire mais jamais transmises avant la bascule. Elles ne sont pas appliquées automatiquement.")}
          </CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-1 sm:shrink-0 sm:flex-nowrap">
          {isAdmin && pendingItems > 0 && (
            <>
              <Button size="sm" variant="outline" onClick={() => setConfirm({ kind: "reapply-all" })}>
                <ListRestart /> {t("Tout réappliquer")}
              </Button>
              <Button size="sm" variant="outline" onClick={() => setConfirm({ kind: "dismiss-all" })}>
                <ListX /> {t("Tout ignorer")}
              </Button>
            </>
          )}
          {onClose && (
            <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label={t("Masquer les conflits")}>
              <X />
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent>
        {!isAdmin ? (
          <p className="text-sm text-muted-foreground">{t("Un administrateur peut les examiner et les réappliquer.")}</p>
        ) : list.isPending ? (
          <BlockSpinner />
        ) : list.isLoadingError ? (
          <LoadError error={list.error} onRetry={() => void list.refetch()} retrying={list.isFetching} />
        ) : items.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("Aucun conflit.")}</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("Table")}</TableHead>
                <TableHead>{t("Clé")}</TableHead>
                <TableHead>{t("Opération")}</TableHead>
                <TableHead>{t("Détectée")}</TableHead>
                <TableHead>{t("Statut")}</TableHead>
                <TableHead className="text-right">
                  <span className="sr-only">{t("Actions")}</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((c) => {
                const id = c.id ?? ""
                const st = statusLabel[c.status ?? ""] ?? { label: c.status ?? "", className: "" }
                const expanded = !!open[id]
                return (
                  <React.Fragment key={id}>
                    <TableRow className={cn(expanded && "border-b-0")}>
                      <TableCell>
                        <button
                          type="button"
                          className="inline-flex items-center gap-1 font-mono text-xs hover:underline"
                          aria-expanded={expanded}
                          onClick={() => setOpen({ ...open, [id]: !expanded })}
                        >
                          <ChevronRight className={cn("size-3.5 transition-transform", expanded && "rotate-90")} />
                          {c.table}
                        </button>
                      </TableCell>
                      <TableCell className="max-w-48 truncate font-mono text-xs" title={c.pk}>
                        {c.pk}
                      </TableCell>
                      <TableCell className={cn("text-xs", c.op === "delete" && "text-destructive")}>{opLabel[c.op ?? ""] ?? c.op}</TableCell>
                      <TableCell className="text-xs text-muted-foreground">{formatDateTime(c.detectedAt)}</TableCell>
                      <TableCell>
                        <Badge variant="outline" className={st.className}>
                          {st.label}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        {c.status === "pending" && (
                          <div className="flex justify-end gap-1">
                            <Button size="sm" variant="outline" onClick={() => setConfirm({ kind: "reapply", c })}>
                              <RotateCcw /> {t("Réappliquer")}
                            </Button>
                            <Button size="sm" variant="ghost" onClick={() => setConfirm({ kind: "dismiss", c })}>
                              {t("Ignorer")}
                            </Button>
                          </div>
                        )}
                      </TableCell>
                    </TableRow>
                    {expanded && (
                      <TableRow className="hover:bg-transparent">
                        <TableCell colSpan={6} className="pt-0">
                          <div className="mb-1 text-xs text-muted-foreground">
                            {t("Mandat {n} · version {v}", { n: c.epoch ?? "", v: c.seq ?? "" })}
                          </div>
                          <pre className="max-h-64 max-w-full overflow-auto rounded-md bg-muted p-3 font-mono text-xs whitespace-pre-wrap break-all">
                            {pretty(c.row) || t("(aucune donnée)")}
                          </pre>
                        </TableCell>
                      </TableRow>
                    )}
                  </React.Fragment>
                )
              })}
            </TableBody>
          </Table>
        )}
      </CardContent>
      <ConfirmDialog
        open={confirm?.kind === "reapply"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={t("Réappliquer cette modification ?")}
        description={
          <>
            {t("La modification de")} <strong>{confirm?.kind === "reapply" && confirm.c.table}</strong> ({confirm?.kind === "reapply" && confirm.c.pk}){" "}
            {t("sera appliquée sur le primaire et copiée sur tous les nœuds. Elle peut remplacer une modification plus récente : vérifiez son contenu avant.")}
          </>
        }
        confirmLabel={t("Réappliquer")}
        onConfirm={() => reapply.mutateAsync(confirm?.kind === "reapply" ? (confirm.c.id ?? "") : "")}
      />
      <ConfirmDialog
        open={confirm?.kind === "dismiss"}
        onOpenChange={(o) => !o && setConfirm(null)}
        destructive
        title={t("Ignorer ce conflit ?")}
        description={t("La modification perdue ne sera pas appliquée. Elle reste visible dans la liste comme « ignorée ».")}
        confirmLabel={t("Ignorer")}
        onConfirm={() => dismiss.mutateAsync(confirm?.kind === "dismiss" ? (confirm.c.id ?? "") : "")}
      />
      <ConfirmDialog
        open={confirm?.kind === "reapply-all"}
        onOpenChange={(o) => !o && setConfirm(null)}
        destructive
        title={t("Réappliquer les {n} modifications en attente ?", { n: pendingItems })}
        description={
          <>
            {t("Elles seront appliquées sur le primaire dans l'ordre où elles ont été faites, puis copiées sur tous les nœuds. Elles")}{" "}
            <strong>{t("remplacent")}</strong>{" "}
            {t("les modifications plus récentes des mêmes éléments, et une suppression perdue supprime l'élément. Tout ou rien : si une seule échoue, aucune n'est appliquée. Après une restauration de sauvegarde, préférez « Tout ignorer ».")}{" "}
            {t("Les changements d'accès (jetons d'API, seconds facteurs, liaisons SSO, clés TSIG, réglages d'accès) restent en attente, et un accès retiré depuis ne revient pas.")}
          </>
        }
        confirmLabel={t("Tout réappliquer")}
        onConfirm={() => reapplyAll.mutateAsync()}
      />
      <ConfirmDialog
        open={confirm?.kind === "dismiss-all"}
        onOpenChange={(o) => !o && setConfirm(null)}
        destructive
        title={t("Ignorer les {n} conflits en attente ?", { n: pendingItems })}
        description={t("Aucune de ces modifications perdues ne sera appliquée. Elles restent visibles dans la liste comme « ignorées ».")}
        confirmLabel={t("Tout ignorer")}
        onConfirm={() => dismissAll.mutateAsync()}
      />
    </Card>
  )
}
