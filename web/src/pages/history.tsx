import * as React from "react"
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Loader2, RotateCcw, Search, TriangleAlert, Undo2 } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { HistoryChange, HistoryEntry } from "@/api/types"
import { TableError } from "@/components/data-table"
import { FormError, LoadError } from "@/components/form-field"
import { PageHeader } from "@/components/page-header"
import { ReadOnlyNote, WriteGuard } from "@/components/read-only"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { useDebounced } from "@/hooks/use-debounced"
import { formatDateTime, formatRelative } from "@/lib/format"
import { changeTitle, entryTitle, fieldName, formatValue, type HistoryKind, kindLabel, reasonHelp, reasonLabel, sortFields, undoErrorMessage } from "@/lib/history"
import { t } from "@/lib/i18n"
import { fmtInt } from "@/lib/logs"
import { serverName, serverText } from "@/lib/server-text"

export default function HistoryPage() {
  const [q, setQ] = React.useState("")
  const [kind, setKind] = React.useState<HistoryKind | "all">("all")
  const [open, setOpen] = React.useState<string | null>(null)
  const search = useDebounced(q.trim(), 300)

  const list = useInfiniteQuery({
    queryKey: qk.historyList(search, kind),
    queryFn: ({ pageParam, signal }) =>
      api.get("/history", {
        query: { limit: 50, cursor: pageParam || undefined, q: search || undefined, kind: kind === "all" ? undefined : kind },
        signal,
      }),
    initialPageParam: "",
    getNextPageParam: (last) => last.nextCursor || undefined,
  })
  const rows = list.data?.pages.flatMap((p) => p.items) ?? []
  const filtered = search !== "" || kind !== "all"

  return (
    <>
      <PageHeader
        title={t("Historique")}
        description={t("Les modifications de la configuration, avec les valeurs avant et après. Chacune peut être annulée tant que rien n'a changé depuis.")}
      />
      <div className="space-y-3">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="relative sm:max-w-xs sm:flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder={t("Auteur, nom, adresse…")}
              className="pl-8"
              aria-label={t("Rechercher dans l'historique")}
              data-table-search=""
            />
          </div>
          <Select value={kind} onValueChange={(v) => setKind(v as HistoryKind | "all")}>
            <SelectTrigger className="w-full sm:w-auto sm:min-w-56" aria-label={t("Filtrer par partie de la configuration")}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t("Toute la configuration")}</SelectItem>
              {(Object.keys(kindLabel) as HistoryKind[]).map((k) => (
                <SelectItem key={k} value={k}>
                  {kindLabel[k]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        <div className="rounded-lg border">
          <Table stacked>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>{t("Date")}</TableHead>
                <TableHead>{t("Auteur")}</TableHead>
                <TableHead>{t("Modification")}</TableHead>
                <TableHead>{t("Cible")}</TableHead>
                <TableHead>{t("État")}</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.isPending ? (
                Array.from({ length: 5 }).map((_, i) => (
                  <TableRow key={i}>
                    {Array.from({ length: 6 }).map((__, j) => (
                      <TableCell key={j}>
                        <Skeleton className="h-4 w-full max-w-28" />
                      </TableCell>
                    ))}
                  </TableRow>
                ))
              ) : list.isError && rows.length === 0 ? (
                <TableRow className="hover:bg-transparent">
                  <TableCell colSpan={6} className="p-0">
                    <TableError error={list.error} onRetry={() => void list.refetch()} retrying={list.isFetching} />
                  </TableCell>
                </TableRow>
              ) : rows.length === 0 ? (
                <TableRow className="hover:bg-transparent">
                  <TableCell colSpan={6} className="h-24 text-center text-muted-foreground">
                    {filtered ? t("Aucune modification pour ces filtres.") : t("Aucune modification pour l'instant.")}
                  </TableCell>
                </TableRow>
              ) : (
                rows.map((e) => (
                  <TableRow key={e.id}>
                    <TableCell label={t("Date")} className="whitespace-nowrap" title={formatDateTime(e.ts)}>
                      {formatDateTime(e.ts)}
                    </TableCell>
                    <TableCell label={t("Auteur")} className="font-medium">
                      {serverName(e.actor) || "—"}
                    </TableCell>
                    <TableCell label={t("Modification")}>
                      <div className="min-w-0">
                        <span className="block">{entryTitle(e)}</span>
                        {e.rows > 1 && <span className="block text-xs text-muted-foreground">{t("{n} éléments", { n: fmtInt.format(e.rows) })}</span>}
                      </div>
                    </TableCell>
                    <TableCell label={t("Cible")} data-empty={e.target ? undefined : ""} className="max-w-56 truncate" title={e.target}>
                      {e.target || "—"}
                    </TableCell>
                    <TableCell label={t("État")} data-empty={e.reason ? undefined : ""}>
                      {e.reason && <Badge variant={e.reason === "undone" ? "secondary" : "outline"}>{reasonLabel[e.reason]}</Badge>}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setOpen(e.id)}
                        aria-label={t("Voir le détail : {a} {c}", { a: entryTitle(e), c: e.target })}
                      >
                        {t("Détail")}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              )}
              {list.isFetchNextPageError && (
                <TableRow className="hover:bg-transparent">
                  <TableCell colSpan={6} className="p-0">
                    <TableError error={list.error} />
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </div>

        <div className="flex items-center justify-between">
          <p className="text-xs text-muted-foreground">
            {rows.length > 1 ? t("{n} modifications affichées", { n: rows.length }) : t("{n} modification affichée", { n: rows.length })}
          </p>
          {list.hasNextPage && (
            <Button variant="outline" onClick={() => list.fetchNextPage()} disabled={list.isFetchingNextPage}>
              {list.isFetchingNextPage && <Loader2 className="animate-spin" />}
              {t("Charger plus")}
            </Button>
          )}
        </div>
      </div>
      <Dialog open={open !== null} onOpenChange={(o) => !o && setOpen(null)}>
        <DialogContent className="max-h-[90dvh] grid-rows-[auto_minmax(0,1fr)_auto] sm:max-w-2xl">
          {open && <EntryDialog key={open} id={open} newest={!filtered && rows[0]?.id === open} onClose={() => setOpen(null)} />}
        </DialogContent>
      </Dialog>
    </>
  )
}

type Action = "undo" | "revert"

/** One entry: its values, then the preview of an undo and its confirmation. */
function EntryDialog({ id, newest, onClose }: { id: string; newest: boolean; onClose: () => void }) {
  const entry = useQuery({ queryKey: qk.historyEntry(id), queryFn: () => api.get("/history/{id}", { params: { id } }) })
  const [action, setAction] = React.useState<Action | null>(null)
  const e = entry.data
  if (action && e) return <UndoPreview entry={e} action={action} onBack={() => setAction(null)} onDone={onClose} />

  return (
    <>
      <DialogHeader>
        <DialogTitle className="pr-6 leading-snug">{e ? entryTitle(e) : t("Détail de la modification")}</DialogTitle>
        <DialogDescription>
          {e ? (
            <>
              {e.target && <span className="font-medium break-all text-foreground">{e.target} · </span>}
              {t("{d} par {u}", { d: formatDateTime(e.ts), u: serverName(e.actor) || "—" })}
              {e.ip && ` (${e.ip})`}
            </>
          ) : (
            t("Chargement…")
          )}
        </DialogDescription>
      </DialogHeader>
      <div className="-mx-1 space-y-3 overflow-y-auto px-1" tabIndex={0} role="group" aria-label={t("Valeurs avant et après")}>
        {entry.isLoadingError ? (
          <LoadError error={entry.error} onRetry={() => void entry.refetch()} retrying={entry.isFetching} />
        ) : !e ? (
          <Skeleton className="h-32 w-full" />
        ) : (
          <>
            {e.reason && (
              <Alert>
                <AlertDescription>
                  {reasonHelp[e.reason]}
                  {e.undoneBy && ` ${t("Annulée par {u} {d}.", { u: serverName(e.undoneBy.actor) || "—", d: formatRelative(e.undoneBy.ts) })}`}
                </AlertDescription>
              </Alert>
            )}
            <Changes list={e.changes} total={e.rows} />
          </>
        )}
      </div>
      <DialogFooter className="sm:flex-wrap">
        <ReadOnlyNote className="sm:mr-auto" />
        {e && !newest && e.reason !== "lost" && e.reason !== "before-restore" && (
          <WriteGuard className="w-full sm:w-auto">
            <Button variant="outline" className="w-full sm:w-auto" onClick={() => setAction("revert")}>
              <RotateCcw /> {t("Revenir à cet état")}
            </Button>
          </WriteGuard>
        )}
        {e?.undoable && (
          <WriteGuard className="w-full sm:w-auto">
            <Button className="w-full sm:w-auto" onClick={() => setAction("undo")}>
              <Undo2 /> {t("Annuler cette modification")}
            </Button>
          </WriteGuard>
        )}
      </DialogFooter>
    </>
  )
}

/** What the undo would change (checked by the server), and its confirmation. */
function UndoPreview({ entry, action, onBack, onDone }: { entry: HistoryEntry; action: Action; onBack: () => void; onDone: () => void }) {
  const qc = useQueryClient()
  const revert = action === "revert"
  const send = (body: { dryRun?: boolean; last?: string }) =>
    revert
      ? api.post("/history/{id}/revert", { params: { id: entry.id }, body })
      : api.post("/history/{id}/undo", { params: { id: entry.id }, body })
  const preview = useQuery({
    queryKey: qk.historyPreview(entry.id, action),
    queryFn: () => send({ dryRun: true }),
    staleTime: Infinity,
    gcTime: 0,
    retry: false,
  })
  const apply = useMutation({
    mutationFn: () => send({ last: preview.data?.last }),
    meta: { silent: true },
    onSuccess: () => {
      toast.success(revert ? t("Configuration remise dans l'état choisi.") : t("Modification annulée."))
      void qc.invalidateQueries({ predicate: (x) => x.queryKey[1] !== "preview" })
      onDone()
    },
  })
  const p = preview.data

  return (
    <>
      <DialogHeader>
        <DialogTitle className="pr-6 leading-snug">{revert ? t("Revenir à cet état ?") : t("Annuler cette modification ?")}</DialogTitle>
        <DialogDescription>
          {revert
            ? t("La configuration revient comme juste après « {a} » ({d}). Tout ce qui a été fait depuis est annulé.", { a: entryTitle(entry), d: formatDateTime(entry.ts) })
            : t("Les valeurs d'avant « {a} » sont remises. Cette annulation sera elle aussi dans l'historique.", { a: entryTitle(entry) })}
        </DialogDescription>
      </DialogHeader>
      <div className="-mx-1 space-y-3 overflow-y-auto px-1" tabIndex={0} role="group" aria-label={t("Aperçu")} aria-busy={preview.isPending}>
        {preview.isPending ? (
          <Skeleton className="h-32 w-full" />
        ) : preview.isError ? (
          <Alert variant="destructive">
            <TriangleAlert />
            <AlertDescription>{undoErrorMessage(preview.error)}</AlertDescription>
          </Alert>
        ) : (
          p && (
            <>
              {revert && (
                <p className="text-sm">
                  {p.count > 1 ? t("{n} modifications seront annulées.", { n: fmtInt.format(p.count) }) : t("1 modification sera annulée.")}
                </p>
              )}
              {p.warnings.map((w) => (
                <Alert key={w}>
                  <TriangleAlert className="text-warning" />
                  <AlertDescription>{serverText(w)}</AlertDescription>
                </Alert>
              ))}
              <p className="text-sm font-medium">{t("Ce qui va changer :")}</p>
              <Changes list={p.changes} total={p.rows} />
              {p.stepUp && <p className="text-xs text-muted-foreground">{t("Une confirmation de votre identité peut être demandée.")}</p>}
            </>
          )
        )}
        <FormError message={apply.error ? undoErrorMessage(apply.error) : undefined} />
      </div>
      <DialogFooter>
        <Button variant="ghost" onClick={onBack} disabled={apply.isPending}>
          {t("Retour")}
        </Button>
        {/* After a refusal the preview is out of date: check again. */}
        {preview.isError || apply.isError ? (
          <Button
            variant="outline"
            disabled={preview.isFetching}
            onClick={() => {
              apply.reset()
              void preview.refetch()
            }}
          >
            {preview.isFetching && <Loader2 className="animate-spin" />}
            {t("Vérifier de nouveau")}
          </Button>
        ) : (
          <Button onClick={() => apply.mutate()} disabled={!p || preview.isFetching || apply.isPending}>
            {apply.isPending && <Loader2 className="animate-spin" />}
            {revert ? t("Revenir à cet état") : t("Annuler cette modification")}
          </Button>
        )}
      </DialogFooter>
    </>
  )
}

const opLabel: Record<HistoryChange["op"], string> = { create: t("créé"), update: t("modifié"), delete: t("supprimé") }

/** Rows changed: each field before and after. */
function Changes({ list, total }: { list: HistoryChange[]; total: number }) {
  if (list.length === 0) return <p className="text-sm text-muted-foreground">{t("Aucune valeur à montrer.")}</p>
  return (
    <ul className="space-y-2">
      {list.map((c, i) => {
        const { kind, name } = changeTitle(c)
        // Settings that were never saved had their default values: nothing was created.
        const op = c.table === "settings" ? "update" : c.op
        return (
          <li key={i} className="rounded-md border">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 border-b bg-muted/40 px-3 py-2 text-sm">
              <span className="text-muted-foreground">{kind}</span>
              <span className="min-w-0 font-medium break-all">{name}</span>
              <Badge variant={op === "delete" ? "destructive" : "secondary"} className="ml-auto">
                {opLabel[op]}
              </Badge>
            </div>
            <dl className="divide-y text-sm">
              {sortFields(c).map((f) => (
                <div key={f.name} className="grid gap-x-4 gap-y-0.5 px-3 py-1.5 sm:grid-cols-[12rem_minmax(0,1fr)]">
                  <dt className="text-muted-foreground">{fieldName(c.table, f.name)}</dt>
                  <dd className="min-w-0 break-words">
                    {op !== "create" && (
                      <span className={op === "update" ? "text-muted-foreground line-through decoration-muted-foreground/50" : undefined}>
                        {op === "update" && <span className="sr-only">{t("avant :")} </span>}
                        {formatValue(c.table, f.name, f.before)}
                      </span>
                    )}
                    {op === "update" && (
                      <>
                        <span aria-hidden className="px-1.5 text-muted-foreground">
                          →
                        </span>
                        <span className="sr-only">{t("après :")} </span>
                      </>
                    )}
                    {op !== "delete" && <span className={op === "update" ? "font-medium" : undefined}>{formatValue(c.table, f.name, f.after)}</span>}
                  </dd>
                </div>
              ))}
            </dl>
          </li>
        )
      })}
      {total > list.length && (
        <li className="text-sm text-muted-foreground">{t("Et {n} autres éléments, non affichés.", { n: fmtInt.format(total - list.length) })}</li>
      )}
    </ul>
  )
}
