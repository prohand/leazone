import * as React from "react"

/* Browser tab title set by a page that knows better than the menu ("LAN · carte"). */

let custom: string | undefined
const listeners = new Set<() => void>()
const set = (v?: string) => {
  custom = v
  listeners.forEach((l) => l())
}
const subscribe = (l: () => void) => {
  listeners.add(l)
  return () => void listeners.delete(l)
}

/** Sets the tab title while the page is shown (nothing while `title` is unknown). */
export function useCustomTitle(title?: string) {
  React.useEffect(() => {
    if (!title) return
    set(title)
    return () => set(undefined)
  }, [title])
}

/** Title set by the current page, if any (read by the layout). */
export const useTitleOverride = () => React.useSyncExternalStore(subscribe, () => custom)
