import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Loader2, Plus, Trash2 } from "lucide-react"
import { api } from "@/api/client"
import { blockRulesQuery, qk } from "@/api/queries"
import type { BlockRule, BlockRuleKind } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { BulkDeleteButton } from "@/components/bulk-delete"
import { ActionsHeader, DataTable, SortHeader, type ColumnDef } from "@/components/data-table"
import { FormError } from "@/components/form-field"
import { WriteGuard } from "@/components/read-only"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { useUndoToast } from "@/components/undo-toast"
import { useUnsavedChanges } from "@/components/unsaved-changes"
import { usePermissions } from "@/hooks/use-cluster"
import { cleanRule, useAddRule } from "@/lib/blocking"
import { errorMessage, fieldError } from "@/lib/errors"
import { formatDateTime, formatRelative } from "@/lib/format"
import { t } from "@/lib/i18n"

const text: Record<BlockRuleKind, { hint: string; empty: string; placeholder: string; regexp: string }> = {
  deny: {
    hint: t("Bloque aussi les sous-domaines. Utile pour un domaine absent des listes."),
    empty: t("Aucun domaine bloqué à la main."),
    placeholder: "pub.example.com",
    regexp: "/^ads?[0-9]*\\./",
  },
  allow: {
    hint: t("La liste blanche gagne toujours : ces domaines (et leurs sous-domaines) ne sont jamais bloqués."),
    empty: t("Aucun domaine autorisé à la main."),
    placeholder: "cdn.example.com",
    regexp: "/^cdn[0-9]+\\.example\\.com$/",
  },
}

/** Manual blacklist ("deny") or whitelist ("allow"). */
export function RulesTab({ kind }: { kind: BlockRuleKind }) {
  const qc = useQueryClient()
  const perms = usePermissions()
  const canEdit = perms.can("config.write")
  const rules = useQuery(blockRulesQuery)
  // Errors are shown under the form (no global toast on top).
  const add = useAddRule({ silent: true })
  const [domain, setDomain] = React.useState("")
  const [comment, setComment] = React.useState("")
  const [error, setError] = React.useState<string>()
  const [deleting, setDeleting] = React.useState<BlockRule | null>(null)
  useUnsavedChanges(domain.trim() !== "" || comment.trim() !== "")
  const texts = text[kind]
  const items = React.useMemo(() => (rules.data?.items ?? []).filter((r) => r.kind === kind), [rules.data, kind])

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: qk.blockRules })
    void qc.invalidateQueries({ queryKey: qk.blockingStatus })
  }
  const undoToast = useUndoToast()
  const deleteRule = (id: string) => api.deleteTracked("/blocking/rules/{id}", { params: { id } })
  const remove = useMutation({
    mutationFn: deleteRule,
    onSuccess: (entry) => {
      undoToast(t("Domaine retiré."), entry)
      refresh()
    },
  })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const d = cleanRule(domain)
    if (!d) return setError(t("Nom de domaine non valide (ex. : example.com). Une expression régulière s'écrit entre deux « / »."))
    if (items.some((r) => r.domain === d)) return setError(t("Ce domaine est déjà dans la liste."))
    setError(undefined)
    add.mutate(
      { domain: d, kind, comment: comment.trim() || undefined },
      {
        onSuccess: () => {
          setDomain("")
          setComment("")
        },
        onError: (err) => setError(fieldError(err, "domain") ?? errorMessage(err)),
      },
    )
  }

  const columns = React.useMemo<ColumnDef<BlockRule>[]>(
    () => [
      {
        accessorKey: "domain",
        header: ({ column }) => <SortHeader column={column} title={t("Domaine")} />,
        cell: ({ row }) => (
          <div className="whitespace-normal">
            <span className="font-mono text-sm break-all">{row.original.domain}</span>
            {/* Phones: the comment column is hidden, the comment goes here. */}
            {row.original.comment && <span className="block text-xs text-muted-foreground sm:hidden">{row.original.comment}</span>}
          </div>
        ),
      },
      {
        accessorKey: "comment",
        header: ({ column }) => <SortHeader column={column} title={t("Commentaire")} />,
        meta: { className: "hidden sm:table-cell" },
        cell: ({ row }) => <span className="text-sm text-muted-foreground">{row.original.comment || "—"}</span>,
      },
      {
        id: "createdAt",
        accessorFn: (r) => r.createdAt ?? "",
        enableGlobalFilter: false,
        header: ({ column }) => <SortHeader column={column} title={t("Ajouté")} />,
        meta: { className: "hidden sm:table-cell" },
        cell: ({ row }) => (
          <span className="text-sm whitespace-nowrap" title={formatDateTime(row.original.createdAt)}>
            {formatRelative(row.original.createdAt)}
          </span>
        ),
      },
      {
        id: "actions",
        header: () => <ActionsHeader />,
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) =>
          canEdit && (
            <div className="flex justify-end">
              <Button
                variant="ghost"
                size="icon-sm"
                className="text-muted-foreground hover:text-destructive"
                aria-label={t("Retirer {name}", { name: row.original.domain ?? "" })}
                onClick={() => setDeleting(row.original)}
              >
                <Trash2 />
              </Button>
            </div>
          ),
      },
    ],
    [canEdit],
  )

  return (
    <div className="space-y-4">
      {perms.allowed("config.write") ? (
        <WriteGuard block>
          <form onSubmit={submit} className="space-y-2 rounded-lg border p-4" data-testid={`rule-form-${kind}`}>
            <div className="grid gap-3 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
              <div className="space-y-2">
                <Label htmlFor={`rule-domain-${kind}`}>{t("Domaine ou expression régulière")}</Label>
                <Input
                  id={`rule-domain-${kind}`}
                  autoCapitalize="none"
                  spellCheck={false}
                  className="font-mono"
                  placeholder={texts.placeholder}
                  value={domain}
                  aria-invalid={!!error}
                  onChange={(e) => {
                    setDomain(e.target.value)
                    setError(undefined)
                  }}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor={`rule-comment-${kind}`}>{t("Commentaire (facultatif)")}</Label>
                <Input id={`rule-comment-${kind}`} value={comment} onChange={(e) => setComment(e.target.value)} placeholder={t("Pourquoi ?")} />
              </div>
              <Button type="submit" disabled={add.isPending}>
                {add.isPending ? <Loader2 className="animate-spin" /> : <Plus />} {t("Ajouter")}
              </Button>
            </div>
            <FormError message={error} />
            <p className="text-xs text-muted-foreground">
              {texts.hint}{" "}
              {t("Expression régulière : entre deux « / », cherchée dans le nom entier. Ex. :")}{" "}
              <code className="font-mono">{texts.regexp}</code>
            </p>
          </form>
        </WriteGuard>
      ) : (
        <p className="text-sm text-muted-foreground">{texts.hint}</p>
      )}
      <DataTable
        columns={columns}
        data={items}
        loading={rules.isPending}
        error={rules.error}
        onRetry={() => void rules.refetch()}
        retrying={rules.isFetching}
        selectable={canEdit}
        bulkActions={(selected, clear) => (
          <BulkDeleteButton
            items={selected}
            label={t("Retirer")}
            title={(n) => (n > 1 ? t("Retirer {n} domaines ?", { n }) : t("Retirer {n} domaine ?", { n }))}
            description={
              kind === "allow"
                ? t("Ils pourront de nouveau être bloqués s'ils sont dans une liste.")
                : t("Ils ne seront plus bloqués, sauf s'ils sont dans une liste.")
            }
            remove={(r) => deleteRule(r.id ?? "")}
            summary={(n) => (n > 1 ? t("{n} domaines retirés.", { n }) : t("{n} domaine retiré.", { n }))}
            onSettled={refresh}
            clear={clear}
          />
        )}
        getRowId={(r) => r.id ?? r.domain ?? ""}
        searchPlaceholder={t("Rechercher un domaine…")}
        initialSorting={[{ id: "domain", desc: false }]}
        empty={texts.empty}
      />
      {deleting && (
        <ConfirmDialog
          open={!!deleting}
          onOpenChange={(o) => !o && setDeleting(null)}
          title={t("Retirer {name} ?", { name: deleting.domain ?? "" })}
          description={
            kind === "allow"
              ? t("Il pourra de nouveau être bloqué s'il est dans une liste.")
              : t("Il ne sera plus bloqué, sauf s'il est dans une liste.")
          }
          confirmLabel={t("Retirer")}
          destructive
          onConfirm={() => remove.mutateAsync(deleting.id ?? "")}
        />
      )}
    </div>
  )
}
