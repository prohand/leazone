import * as React from "react"

const listeners = new Set<() => void>()
const subscribe = (l: () => void) => {
  listeners.add(l)
  return () => void listeners.delete(l)
}
// Storage blocked: the choice lasts until the page is closed.
const memory = new Map<string, boolean>()

function read(key: string): boolean {
  const m = memory.get(key)
  if (m !== undefined) return m
  try {
    return localStorage.getItem(key) === "hidden"
  } catch {
    return false
  }
}

function write(key: string, hidden: boolean) {
  memory.set(key, hidden)
  try {
    if (hidden) localStorage.setItem(key, "hidden")
    else localStorage.removeItem(key)
  } catch {
    // see memory
  }
  listeners.forEach((l) => l())
}

/** A block the user can hide, kept in this browser: [hidden, hide, show]. */
export function useDismissed(key: string): [boolean, () => void, () => void] {
  const hidden = React.useSyncExternalStore(subscribe, () => read(key))
  return [hidden, () => write(key, true), () => write(key, false)]
}
