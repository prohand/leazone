import * as React from "react"
import { Trash2 } from "lucide-react"
import { toast } from "sonner"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { Button } from "@/components/ui/button"
import { errorMessage } from "@/lib/errors"

/**
 * Runs `fn` on every item, a few at a time. Returns the number of successes
 * and the first error (the others are usually the same).
 */
export async function runAll<T>(items: T[], fn: (item: T) => Promise<unknown>, concurrency = 4) {
  let next = 0
  let ok = 0
  let failed = 0
  let firstError: unknown
  const worker = async () => {
    while (next < items.length) {
      const item = items[next++]
      try {
        await fn(item)
        ok++
      } catch (e) {
        failed++
        firstError ??= e
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, worker))
  return { ok, failed, firstError }
}

/**
 * "Supprimer" button of a table selection: one confirmation, the existing
 * per-item DELETE calls, then one summary toast.
 */
export function BulkDeleteButton<T>({
  items,
  label = "Supprimer",
  title,
  description,
  remove,
  summary,
  onSettled,
  clear,
}: {
  items: T[]
  label?: string
  /** Title of the confirmation, e.g. n => `Supprimer ${n} enregistrements ?` */
  title: (n: number) => string
  description?: React.ReactNode
  /** Deletes one item (throws on failure). */
  remove: (item: T) => Promise<unknown>
  /** Success text, e.g. n => `${n} enregistrements supprimés.` */
  summary: (n: number) => string
  /** Called once at the end (refresh the lists). */
  onSettled: () => void
  /** Empties the table selection. */
  clear: () => void
}) {
  const [open, setOpen] = React.useState(false)
  const n = items.length
  const run = async () => {
    const r = await runAll(items, remove)
    onSettled()
    clear()
    if (r.failed === 0) toast.success(summary(r.ok))
    else
      toast.error(r.ok ? `${summary(r.ok)} Échec pour ${r.failed} sur ${n}.` : `Échec pour ${r.failed} sur ${n}.`, {
        description: errorMessage(r.firstError),
      })
  }
  return (
    <>
      <Button variant="destructive" size="sm" onClick={() => setOpen(true)} disabled={n === 0}>
        <Trash2 /> {label} ({n})
      </Button>
      {open && (
        <ConfirmDialog
          open={open}
          onOpenChange={setOpen}
          title={title(n)}
          description={description}
          confirmLabel={label}
          destructive
          onConfirm={run}
        />
      )}
    </>
  )
}
