import * as React from "react"

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)

/** New stored values under a form being edited: the fields the user changed since `base` are kept. */
export function mergeForm<T extends object>(base: T, form: T, next: T): T {
  const out = { ...next }
  for (const k of Object.keys(form) as (keyof T)[]) if (!same(form[k], base[k])) out[k] = form[k]
  return out
}

/**
 * State of a settings form that follows the stored values (`saved`). When they
 * change (another card, another admin), the fields the user has not touched
 * are updated and the others keep what was typed.
 * After a save, call setForm with the answer of the server.
 */
export function useSyncedForm<T extends object>(saved: T): [T, React.Dispatch<React.SetStateAction<T>>]
export function useSyncedForm<T extends object>(
  saved: T | undefined,
): [T | undefined, React.Dispatch<React.SetStateAction<T | undefined>>]
export function useSyncedForm<T extends object>(saved: T | undefined) {
  const [form, setForm] = React.useState(saved)
  const [base, setBase] = React.useState(saved)
  // State adjusted while rendering: React renders again at once, no frame shows the old values.
  if (saved && !same(saved, base)) {
    setBase(saved)
    setForm(form && base ? mergeForm(base, form, saved) : saved)
  }
  return [form, setForm]
}
