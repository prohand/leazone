import * as React from "react"
import {
  columnFilteringFeature,
  createFilteredRowModel,
  createPaginatedRowModel,
  createSortedRowModel,
  functionalUpdate,
  globalFilteringFeature,
  metaHelper,
  rowPaginationFeature,
  rowSelectionFeature,
  rowSortingFeature,
  sortFn_alphanumeric,
  sortFn_basic,
  sortFn_datetime,
  sortFn_text,
  tableFeatures,
  useTable,
  type Column,
  type ColumnDef as TanstackColumnDef,
  type FilterFn,
  type PaginationState,
  type RowSelectionState,
  type SortFn,
  type SortingState,
} from "@tanstack/react-table"
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight, CircleAlert, RefreshCw, Rows3, Rows4, Search } from "lucide-react"
import { Filters } from "@/components/filters"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { setDensity, useDensity } from "@/hooks/use-density"
import { errorMessage } from "@/lib/errors"
import { matchesSearch } from "@/lib/search"
import { cn } from "@/lib/utils"
import { t } from "@/lib/i18n"

/** Extra settings of a column. */
type ColumnMetaInfo = {
  /** Name shown in front of the value in a stacked row (see `stacked`). */
  label?: string
  /** Classes added to the column's header and cells, e.g. "hidden sm:table-cell" to hide it on small screens. */
  className?: string
}

/** Features of every table of the application: sorting, search box, pages and row selection. */
const features = tableFeatures({
  columnFilteringFeature,
  globalFilteringFeature,
  rowSortingFeature,
  rowPaginationFeature,
  rowSelectionFeature,
  filteredRowModel: createFilteredRowModel(),
  sortedRowModel: createSortedRowModel(),
  paginatedRowModel: createPaginatedRowModel(),
  sortFns: { alphanumeric: sortFn_alphanumeric, basic: sortFn_basic, datetime: sortFn_datetime, text: sortFn_text },
  columnMeta: metaHelper<ColumnMetaInfo>(),
})
type Features = typeof features

/** Column of a DataTable. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type ColumnDef<T extends object> = TanstackColumnDef<Features, T, any>
/** Custom sort of a DataTable column (`sortFn`). */
export type SortingFn<T extends object> = SortFn<Features, T>

/** Sortable column header. */
export function SortHeader<T extends object>({ column, title }: { column: Column<Features, T, unknown>; title: string }) {
  const dir = column.getIsSorted()
  const Icon = dir === "asc" ? ArrowUp : dir === "desc" ? ArrowDown : ArrowUpDown
  return (
    <Button
      variant="ghost"
      size="sm"
      className="-ml-2 h-8 px-2 data-[active=true]:text-foreground"
      data-active={!!dir}
      onClick={() => column.toggleSorting(dir === "asc")}
    >
      {title}
      <Icon className={cn("size-3.5", !dir && "opacity-40")} />
    </Button>
  )
}

/** Header of an action column, read by screen readers only. */
export function ActionsHeader() {
  return <span className="sr-only">{t("Actions")}</span>
}

/**
 * Content of a `cell` or `header`. The function is called, not used as a
 * component (flexRender does that): a new `columns` array would remount every
 * cell, closing an open menu and losing the focus. So they cannot use hooks.
 */
function renderDef<C>(def: React.ReactNode | ((ctx: C) => React.ReactNode), ctx: C): React.ReactNode {
  return typeof def === "function" ? def(ctx) : def
}

// Case and accent insensitive "contains".
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const containsFilter: FilterFn<Features, any> = (row, columnId, value: string) => matchesSearch([row.getValue(columnId)], value)

export const pageSizes = [25, 50, 100, 250] as const
const pageSizeKey = "leazone.pageSize"

/** Page size chosen last (shared by every table), 50 by default. */
function savedPageSize(): number {
  try {
    const n = Number(localStorage.getItem(pageSizeKey))
    return (pageSizes as readonly number[]).includes(n) ? n : 50
  } catch {
    return 50
  }
}

// Checkbox column added in front of the others when rows can be selected.
function selectColumn<T extends object>(): ColumnDef<T> {
  return {
    id: "__select",
    enableSorting: false,
    enableGlobalFilter: false,
    meta: { className: "w-8 pr-0" },
    header: ({ table }) => {
      const all = table.getIsAllPageRowsSelected()
      const some = table.getIsSomePageRowsSelected()
      const any = table.getRowModel().rows.some((r) => r.getCanSelect())
      return (
        <Checkbox
          checked={all ? true : some ? "indeterminate" : false}
          onCheckedChange={(v) => table.toggleAllPageRowsSelected(!!v)}
          disabled={!any}
          aria-label={t("Sélectionner toutes les lignes de la page")}
          className="translate-y-0.5"
        />
      )
    },
    cell: ({ row }) =>
      row.getCanSelect() ? (
        <Checkbox
          checked={row.getIsSelected()}
          onCheckedChange={(v) => row.toggleSelected(!!v)}
          aria-label={t("Sélectionner la ligne")}
          className="translate-y-0.5"
        />
      ) : null,
  }
}

/** Loading failure shown in place of the rows, with a retry button. */
export function TableError({ error, onRetry, retrying }: { error: unknown; onRetry?: () => void; retrying?: boolean }) {
  return (
    <div role="alert" className="flex min-h-24 flex-col items-center justify-center gap-3 px-4 py-6 text-center text-sm" data-testid="table-error">
      <p className="flex items-start gap-2 text-destructive">
        <CircleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
        <span>{t("Chargement impossible : {e}", { e: errorMessage(error) })}</span>
      </p>
      {onRetry && (
        <Button type="button" variant="outline" size="sm" onClick={onRetry} disabled={retrying}>
          <RefreshCw className={cn(retrying && "animate-spin")} /> {t("Réessayer")}
        </Button>
      )}
    </div>
  )
}

export function DataTable<T extends object>({
  columns,
  data,
  loading,
  error,
  onRetry,
  retrying,
  searchPlaceholder = t("Rechercher…"),
  toolbar,
  filters,
  activeFilters = 0,
  empty = t("Aucun élément."),
  emptyFiltered = t("Aucun résultat."),
  initialSorting = [],
  getRowId,
  onRowClick,
  rowClassName,
  search,
  onSearchChange,
  searchAutoFocus,
  paginate = true,
  selectable,
  bulkActions,
  stacked,
}: {
  columns: ColumnDef<T>[]
  data: T[] | undefined
  loading?: boolean
  /**
   * Loading error (e.g. `query.error`): shown with a "Réessayer" button instead of
   * the empty text, or above the rows when older data is still shown.
   */
  error?: unknown
  onRetry?: () => void
  /** Spins the retry button (e.g. `query.isFetching`). */
  retrying?: boolean
  searchPlaceholder?: string
  toolbar?: React.ReactNode
  /** Filters when there are several: behind one button on a phone, with the number of those set. */
  filters?: React.ReactNode
  activeFilters?: number
  empty?: React.ReactNode
  /** Shown instead of `empty` when the search finds nothing. */
  emptyFiltered?: React.ReactNode
  initialSorting?: SortingState
  getRowId?: (row: T) => string
  /** Makes rows clickable (and keyboard focusable). */
  onRowClick?: (row: T) => void
  rowClassName?: (row: T) => string | undefined
  /** Controlled search text (e.g. kept in the URL); uncontrolled when omitted. */
  search?: string
  onSearchChange?: (value: string) => void
  searchAutoFocus?: boolean
  /** Rows split in pages (25 to 250 rows). Turn off for tables that stay small. */
  paginate?: boolean
  /** Adds a checkbox column; a function tells which rows can be selected. Needs a stable `getRowId`. */
  selectable?: boolean | ((row: T) => boolean)
  /** On a phone, each row is a card (for tables too wide to hide columns). */
  stacked?: boolean
  /** Buttons shown while rows are selected (e.g. "Supprimer"); `clear` empties the selection. */
  bulkActions?: (selected: T[], clear: () => void) => React.ReactNode
}) {
  const [sorting, setSorting] = React.useState<SortingState>(initialSorting)
  const [ownFilter, setOwnFilter] = React.useState("")
  const [pagination, setPagination] = React.useState<PaginationState>(() => ({ pageIndex: 0, pageSize: savedPageSize() }))
  const [rowSelection, setRowSelection] = React.useState<RowSelectionState>({})
  const globalFilter = search ?? ownFilter
  const setGlobalFilter = (v: string) => (onSearchChange ? onSearchChange(v) : setOwnFilter(v))
  const firstPage = () => setPagination((p) => (p.pageIndex === 0 ? p : { ...p, pageIndex: 0 }))

  // A new search (typed here or set from the URL) starts on the first page.
  React.useEffect(firstPage, [globalFilter])

  const allColumns = React.useMemo(() => (selectable ? [selectColumn<T>(), ...columns] : columns), [columns, selectable])
  const canSelect = typeof selectable === "function" ? selectable : undefined

  const table = useTable({
    features,
    data: data ?? [],
    columns: allColumns,
    state: {
      sorting,
      globalFilter,
      pagination: paginate ? pagination : { pageIndex: 0, pageSize: Number.MAX_SAFE_INTEGER },
      rowSelection,
    },
    onSortingChange: (u) => {
      setSorting(u)
      firstPage()
    },
    onGlobalFilterChange: (u) => setGlobalFilter(String((typeof u === "function" ? u(globalFilter) : u) ?? "")),
    onPaginationChange: (u) => setPagination((p) => functionalUpdate(u, p)),
    onRowSelectionChange: (u) => setRowSelection((s) => functionalUpdate(u, s)),
    // Data refreshed in the background (leases every 5 s) keeps the current page.
    autoResetPageIndex: false,
    enableRowSelection: canSelect ? (row) => canSelect(row.original) : !!selectable,
    globalFilterFn: containsFilter,
    getRowId: getRowId ? (row: T) => getRowId(row) : undefined,
  })

  const rows = table.getRowModel().rows
  const filteredCount = table.getPrePaginatedRowModel().rows.length
  const pageCount = Math.max(1, Math.ceil(filteredCount / pagination.pageSize))
  const colCount = table.getAllLeafColumns().length
  const showPager = paginate && filteredCount > pageSizes[0]

  // Fewer rows than before (deleted, filtered from outside): stay on an existing page.
  React.useEffect(() => {
    if (pagination.pageIndex > pageCount - 1) setPagination((p) => ({ ...p, pageIndex: pageCount - 1 }))
  }, [pagination.pageIndex, pageCount])

  // Selected rows that are gone (deleted, list reloaded) leave the selection.
  React.useEffect(() => {
    if (!selectable) return
    setRowSelection((sel) => {
      const ids = Object.keys(sel)
      if (ids.length === 0) return sel
      const present = new Set(table.getCoreRowModel().rows.filter((r) => r.getCanSelect()).map((r) => r.id))
      const kept = ids.filter((id) => present.has(id))
      return kept.length === ids.length ? sel : Object.fromEntries(kept.map((id) => [id, true as const]))
    })
  }, [data, selectable, table])

  // Only the selected rows that the current search shows are acted on.
  const selected = selectable ? table.getFilteredSelectedRowModel().rows.map((r) => r.original) : []
  const clearSelection = () => setRowSelection({})
  const allPageSelected = rows.length > 0 && table.getIsAllPageRowsSelected()
  const selectableFiltered = selectable ? table.getPrePaginatedRowModel().rows.filter((r) => r.getCanSelect()) : []
  const selectAllFiltered = () => setRowSelection(Object.fromEntries(selectableFiltered.map((r) => [r.id, true as const])))

  const hasRows = !!data && data.length > 0
  const showError = !loading && !!error
  const density = useDensity()
  const compact = density === "compact"

  return (
    <div className="space-y-3">
      {/* The search box keeps a usable width: when the filters do not fit next to it, they go below. */}
      <div className={cn("flex gap-2 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between", filters ? "flex-wrap items-center" : "flex-col")}>
        <div className={cn("relative sm:max-w-xs sm:min-w-56 sm:flex-1", filters && "min-w-0 flex-1")}>
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={globalFilter}
            onChange={(e) => setGlobalFilter(e.target.value)}
            placeholder={searchPlaceholder}
            autoFocus={searchAutoFocus}
            className="pl-8"
            aria-label={t("Rechercher")}
            aria-keyshortcuts="/"
            data-table-search=""
          />
        </div>
        <div className={cn("flex flex-wrap items-center gap-2", filters && "max-sm:contents")}>
          {filters && <Filters active={activeFilters}>{filters}</Filters>}
          {toolbar}
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={() => setDensity(compact ? "normal" : "compact")}
            aria-pressed={compact}
            aria-label={t("Lignes compactes")}
            title={compact ? t("Lignes normales") : t("Lignes compactes (une ligne par entrée)")}
            data-testid="density-toggle"
          >
            {compact ? <Rows3 /> : <Rows4 />}
          </Button>
        </div>
      </div>
      {selected.length > 0 && (
        <div
          className="flex flex-wrap items-center gap-2 rounded-lg border bg-muted/50 px-3 py-2 text-sm"
          data-testid="table-selection"
        >
          <span className="font-medium" aria-live="polite">
            {t(selected.length > 1 ? "{n} sélectionnés" : "{n} sélectionné", { n: selected.length })}
          </span>
          {allPageSelected && selected.length < selectableFiltered.length && (
            <Button variant="link" size="sm" className="h-auto px-1" onClick={selectAllFiltered}>
              {t("Sélectionner les {n} lignes", { n: selectableFiltered.length })}
            </Button>
          )}
          <Button variant="ghost" size="sm" onClick={clearSelection}>
            {t("Tout désélectionner")}
          </Button>
          {bulkActions && <div className="ml-auto flex flex-wrap items-center gap-2">{bulkActions(selected, clearSelection)}</div>}
        </div>
      )}
      {showError && hasRows && (
        <div role="alert" className="flex flex-wrap items-center gap-2 text-sm text-destructive">
          <CircleAlert className="size-4 shrink-0" aria-hidden />
          <span>{t("Mise à jour impossible : {e}", { e: errorMessage(error) })}</span>
          {onRetry && (
            <Button type="button" variant="outline" size="sm" onClick={onRetry} disabled={retrying}>
              <RefreshCw className={cn(retrying && "animate-spin")} /> {t("Réessayer")}
            </Button>
          )}
        </div>
      )}
      <div className="overflow-hidden rounded-lg border bg-card *:data-[slot=table-container]:rounded-none" data-density={density}>
        <Table stacked={stacked}>
          <TableHeader>
            {table.getHeaderGroups().map((hg) => (
              <TableRow key={hg.id} className="hover:bg-transparent">
                {hg.headers.map((h) => {
                  const dir = h.column.getIsSorted()
                  return (
                    <TableHead
                      key={h.id}
                      className={cn("text-sm text-muted-foreground", h.column.columnDef.meta?.className)}
                      aria-sort={
                        h.column.getCanSort() ? (dir === "asc" ? "ascending" : dir === "desc" ? "descending" : "none") : undefined
                      }
                    >
                      {h.isPlaceholder ? null : renderDef(h.column.columnDef.header, h.getContext())}
                    </TableHead>
                  )
                })}
              </TableRow>
            ))}
          </TableHeader>
          <TableBody>
            {loading ? (
              Array.from({ length: 4 }).map((_, i) => (
                <TableRow key={i}>
                  {Array.from({ length: colCount }).map((__, j) => (
                    <TableCell key={j}>
                      <Skeleton className="h-4 w-full max-w-32" />
                    </TableCell>
                  ))}
                </TableRow>
              ))
            ) : rows.length === 0 ? null : (
              rows.map((row) => (
                <TableRow
                  key={row.id}
                  className={cn(onRowClick && "cursor-pointer", rowClassName?.(row.original))}
                  data-state={row.getIsSelected() ? "selected" : undefined}
                  tabIndex={onRowClick ? 0 : undefined}
                  onClick={
                    onRowClick
                      ? (e) => {
                          // Clicks on buttons, links, switches... inside the row keep their own behavior.
                          if ((e.target as HTMLElement).closest("button, a, input, [role=switch], [role=menuitem]")) return
                          onRowClick(row.original)
                        }
                      : undefined
                  }
                  onKeyDown={
                    onRowClick
                      ? (e) => {
                          if (e.key === "Enter" && e.target === e.currentTarget) onRowClick(row.original)
                        }
                      : undefined
                  }
                >
                  {row.getAllCells().map((cell) => (
                    <TableCell key={cell.id} label={cell.column.columnDef.meta?.label} className={cell.column.columnDef.meta?.className}>
                      {renderDef(cell.column.columnDef.cell, cell.getContext())}
                    </TableCell>
                  ))}
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        {/* Outside the table (which may scroll sideways on a phone) so the message stays in view. */}
        {!loading && rows.length === 0 && showError && !hasRows && <TableError error={error} onRetry={onRetry} retrying={retrying} />}
        {!loading && rows.length === 0 && !(showError && !hasRows) && (
          <div className="flex min-h-24 items-center justify-center px-4 py-6 text-center text-sm text-muted-foreground" data-testid="table-empty">
            {globalFilter ? emptyFiltered : empty}
          </div>
        )}
      </div>
      {!loading && hasRows && (
        <div className="flex flex-col gap-2 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
          <p data-testid="table-count">
            {showPager
              ? t("{a}–{b} sur {n}", { a: pagination.pageIndex * pagination.pageSize + 1, b: pagination.pageIndex * pagination.pageSize + rows.length, n: filteredCount })
              : t("{n} sur {total}", { n: filteredCount, total: data.length })}
            {showPager && filteredCount !== data.length && t(" ({n} au total)", { n: data.length })}
          </p>
          {showPager && (
            <nav className="flex items-center gap-2" aria-label={t("Pages du tableau")}>
              <span className="hidden sm:inline">{t("Lignes par page")}</span>
              <Select
                value={String(pagination.pageSize)}
                onValueChange={(v) => {
                  const size = Number(v)
                  try {
                    localStorage.setItem(pageSizeKey, String(size))
                  } catch {
                    // private mode: the choice lasts until the page is reloaded
                  }
                  // Keep the first visible row on screen.
                  setPagination((p) => ({ pageSize: size, pageIndex: Math.floor((p.pageIndex * p.pageSize) / size) }))
                }}
              >
                <SelectTrigger size="sm" className="w-20" aria-label={t("Lignes par page")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {pageSizes.map((n) => (
                    <SelectItem key={n} value={String(n)}>
                      {n}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <span className="tabular-nums" aria-live="polite">
                {t("Page {p} / {n}", { p: pagination.pageIndex + 1, n: pageCount })}
              </span>
              <Button
                variant="outline"
                size="icon-sm"
                onClick={() => table.previousPage()}
                disabled={!table.getCanPreviousPage()}
                aria-label={t("Page précédente")}
              >
                <ChevronLeft />
              </Button>
              <Button
                variant="outline"
                size="icon-sm"
                onClick={() => table.nextPage()}
                disabled={!table.getCanNextPage()}
                aria-label={t("Page suivante")}
              >
                <ChevronRight />
              </Button>
            </nav>
          )}
        </div>
      )}
    </div>
  )
}
