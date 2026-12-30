import * as React from "react"
import { useBlocker } from "react-router"
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { t } from "@/lib/i18n"

/*
 * Unsaved changes: one "Abandonner les modifications ?" question for the
 * whole application, asked by form dialogs (useDiscardGuard) and when the
 * user leaves a page with a modified form (useUnsavedChanges).
 * <UnsavedChangesHost /> (in the layout) shows the question.
 */

// ---- the question ----

type Question = { promise: Promise<boolean>; answer: (discard: boolean) => void }
let question: Question | null = null
const listeners = new Set<() => void>()
const subscribe = (fn: () => void) => {
  listeners.add(fn)
  return () => void listeners.delete(fn)
}
const setQuestion = (q: Question | null) => {
  question = q
  listeners.forEach((fn) => fn())
}

/** Asks "Abandonner les modifications ?": true when the user chooses to discard them. */
export function confirmDiscard(): Promise<boolean> {
  if (question) return question.promise
  let answer!: (discard: boolean) => void
  const promise = new Promise<boolean>((resolve) => {
    answer = (discard) => {
      setQuestion(null)
      resolve(discard)
    }
  })
  setQuestion({ promise, answer })
  return promise
}

// ---- forms of the current page ----

const dirtyForms = new Set<object>()

/**
 * Marks a page form as modified: leaving the page (link, back button, tab of
 * the same page, closing the browser tab) asks first.
 */
export function useUnsavedChanges(dirty: boolean) {
  const [id] = React.useState(() => ({}))
  React.useEffect(() => {
    if (!dirty) return
    dirtyForms.add(id)
    return () => void dirtyForms.delete(id)
  }, [dirty, id])
}

/**
 * Guards the closing of a form dialog (Escape, click outside, Annuler):
 * when the form was modified, asks before closing. Returns the function to
 * give to the dialog's `onOpenChange` and to call from "Annuler".
 *
 * Give either `dirty` (computed by the dialog), or `value` (the form state):
 * the dialog is then modified when `value` differs from what it was before
 * the user's first key, click or input in it.
 *
 *   const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: form })
 *   <Dialog open={open} onOpenChange={requestOpenChange}>
 *   <Button onClick={() => requestOpenChange(false)}>Annuler</Button>
 */
export function useDiscardGuard({
  open,
  onOpenChange,
  dirty,
  value,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  dirty?: boolean
  value?: unknown
}): (open: boolean) => void {
  const baseline = React.useRef<string | undefined>(undefined)
  const touched = React.useRef(false)
  const wasOpen = React.useRef(false)
  const asking = React.useRef(false)
  const latest = React.useRef({ value, dirty, onOpenChange })
  React.useLayoutEffect(() => {
    latest.current = { value, dirty, onOpenChange }
    if (open !== wasOpen.current) touched.current = false
    wasOpen.current = open
    // Until the user types or clicks, changes are the dialog filling its form
    // (on opening, when a list arrives...): they are the reference.
    if (open && !touched.current && value !== undefined) baseline.current = JSON.stringify(value)
  })
  React.useEffect(() => {
    if (!open) return
    const touch = () => void (touched.current = true)
    // Typing, pasting, autofill, clicks (selects, switches...).
    const events = ["keydown", "pointerdown", "input"] as const
    events.forEach((t) => document.addEventListener(t, touch, true))
    return () => {
      events.forEach((t) => document.removeEventListener(t, touch, true))
      // Closed meanwhile (a save in progress has succeeded): nothing left to discard.
      if (asking.current) question?.answer(false)
    }
  }, [open])

  return React.useCallback((next: boolean) => {
    const { value, dirty, onOpenChange } = latest.current
    const modified = dirty ?? (baseline.current !== undefined && JSON.stringify(value) !== baseline.current)
    if (next || !modified) return onOpenChange(next)
    asking.current = true
    void confirmDiscard().then((discard) => {
      asking.current = false
      if (discard) latest.current.onOpenChange(false)
    })
  }, [])
}

// ---- host ----

/** Shows the question and guards the navigation away from modified forms. Once, in the layout. */
export function UnsavedChangesHost() {
  const current = React.useSyncExternalStore(subscribe, () => question)

  // Only a real change of page or tab (?tab=) is blocked, not the same address again.
  const blocker = useBlocker(
    ({ currentLocation, nextLocation }) =>
      dirtyForms.size > 0 &&
      (currentLocation.pathname !== nextLocation.pathname || currentLocation.search !== nextLocation.search),
  )
  React.useEffect(() => {
    if (blocker.state !== "blocked") return
    void confirmDiscard().then((discard) => (discard ? blocker.proceed() : blocker.reset()))
  }, [blocker])

  // Reload or closing of the browser tab: the browser asks with its own words.
  React.useEffect(() => {
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (dirtyForms.size === 0) return
      e.preventDefault()
      e.returnValue = ""
    }
    window.addEventListener("beforeunload", onBeforeUnload)
    return () => window.removeEventListener("beforeunload", onBeforeUnload)
  }, [])

  return (
    <AlertDialog open={!!current} onOpenChange={(o) => !o && current?.answer(false)}>
      <AlertDialogContent data-testid="discard-changes">
        <AlertDialogHeader>
          <AlertDialogTitle>{t("Abandonner les modifications ?")}</AlertDialogTitle>
          <AlertDialogDescription>{t("Les changements pas encore enregistrés seront perdus.")}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>{t("Continuer la saisie")}</AlertDialogCancel>
          <Button variant="destructive" onClick={() => current?.answer(true)}>
            {t("Abandonner")}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
