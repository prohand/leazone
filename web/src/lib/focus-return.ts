/*
 * Focus after a dialog. Radix gives it back only to a <DialogTrigger>, and
 * most dialogs here are opened by a state: without this, the keyboard starts
 * again from the top of the page each time one closes.
 *
 * The opener cannot be read when the dialog opens: it may be the item of a
 * menu that closes at the same moment. So the last places the user was at are
 * kept, and the most recent one still there is taken.
 */

/** A place, and the elements around it: once removed from the page, it no longer knows them. */
export type Place<E> = { el: E; around: E[] }

/** What the choice needs to know of an element (a fake one in the tests). */
export type Dom<E> = {
  /** Still in the page, and it takes the focus. */
  focus: (el: E) => boolean
  connected: (el: E) => boolean
  /** Dialog, menu or list on top of the page: what was in it goes away with it. */
  layer: (el: E) => boolean
  /** First element inside that takes the focus. */
  firstIn: (el: E) => E | undefined
}

/**
 * Puts the focus on the most recent place still in the page. When the opener
 * itself is gone (deleted row), on what is nearest: the first control of what
 * was around it, up to `root`. Returns the element, if any.
 */
export function returnFocus<E>(places: Place<E>[], root: E | null, dom: Dom<E>): E | undefined {
  for (let i = places.length - 1; i >= 0; i--) {
    const { el, around } = places[i]
    if (dom.connected(el)) {
      if (dom.focus(el)) return el
    } else if (around.some(dom.layer)) continue
    for (const box of around) {
      if (box === root) break
      if (!dom.connected(box)) continue
      const near = dom.firstIn(box)
      if (near && dom.focus(near)) return near
    }
    break
  }
  return root && dom.focus(root) ? root : undefined
}

const MAX_PLACES = 20
const FOCUSABLE = 'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])'
const LAYER = '[role="dialog"], [role="alertdialog"], [role="menu"], [role="listbox"]'

let places: Place<HTMLElement>[] = []

const dom: Dom<HTMLElement> = {
  focus: (el) => {
    el.focus()
    return document.activeElement === el
  },
  connected: (el) => el.isConnected,
  layer: (el) => el.matches(LAYER),
  firstIn: (el) => el.querySelector<HTMLElement>(FOCUSABLE) ?? undefined,
}

function remember(target: EventTarget | null) {
  const el = target instanceof Element ? target.closest<HTMLElement>(FOCUSABLE) : null
  if (!el || places.at(-1)?.el === el) return
  const around: HTMLElement[] = []
  for (let p = el.parentElement; p; p = p.parentElement) around.push(p)
  places = [...places.slice(1 - MAX_PLACES), { el, around }]
}

if (typeof document !== "undefined") {
  document.addEventListener("focusin", (e) => remember(e.target), true)
  // Safari does not focus a button that is clicked.
  document.addEventListener("pointerdown", (e) => remember(e.target), true)
}

const focusLost = () => !document.activeElement || document.activeElement === document.body

let stopWatch: (() => void) | undefined

/** For `onCloseAutoFocus` of the dialogs. */
export function onDialogClosed(e: Event) {
  if (e.defaultPrevented) return
  e.preventDefault() // the choice of Radix: nothing
  // Another dialog, or the new page, already has it.
  if (!focusLost()) return
  const give = () => returnFocus(places, document.getElementById("main"), dom)
  const el = give()
  stopWatch?.()
  if (!el) return
  // A deleted row leaves with the next refresh of its list, after the dialog.
  const watch = new MutationObserver(() => {
    if (el.isConnected) return
    stop()
    if (focusLost()) give()
  })
  const timer = window.setTimeout(() => stop(), 5000)
  const stop = () => {
    watch.disconnect()
    window.clearTimeout(timer)
    stopWatch = undefined
  }
  stopWatch = stop
  watch.observe(document.body, { childList: true, subtree: true })
}
