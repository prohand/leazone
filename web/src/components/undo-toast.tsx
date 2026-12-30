import { useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { api, isApiError } from "@/api/client"
import { usePermissions } from "@/hooks/use-cluster"
import { errorMessage } from "@/lib/errors"
import { t, tr } from "@/lib/i18n"
import { serverText } from "@/lib/server-text"

/** Undoes one entry of the configuration history, then refreshes the pages. */
export function useUndoEntry() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api.post("/history/{id}/undo", { params: { id }, body: {} }),
    meta: { silent: true },
    onSuccess: (r) => {
      void qc.invalidateQueries()
      toast.success(t("Modification annulée."), { description: r.warnings.map((w) => serverText(w)).join(" ") || undefined })
    },
    onError: async (e) => {
      // Already told by a global handler (read-only cluster node).
      if (isApiError(e) && e.notified) return
      // The labels of the history are only needed here: not loaded with every page that deletes something.
      const description = await import("@/lib/history").then((m) => m.undoErrorMessage(e), () => errorMessage(e))
      toast.error(t("Annulation impossible"), { description })
    },
  })
}

/**
 * Success toast of a deletion, with an "Annuler" button when the user may
 * undo it. `entry` comes from api.deleteTracked.
 */
export function useUndoToast() {
  const canUndo = usePermissions().can("config.write")
  const { mutate } = useUndoEntry()
  return (message: string, entry?: string) =>
    toast.success(message, entry && canUndo ? { duration: 10_000, action: { label: tr("Annuler", "Undo"), onClick: () => mutate(entry) } } : undefined)
}
