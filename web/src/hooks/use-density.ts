import * as React from "react"

/*
 * Row density of every table ("compact": less space around each row), kept
 * in this browser and shared live by all the tables on screen.
 */

export type Density = "normal" | "compact"
const KEY = "leazone.density"
const listeners = new Set<() => void>()

function read(): Density {
  try {
    return localStorage.getItem(KEY) === "compact" ? "compact" : "normal"
  } catch {
    return "normal"
  }
}

let current: Density = read()

export function setDensity(d: Density) {
  current = d
  try {
    if (d === "compact") localStorage.setItem(KEY, d)
    else localStorage.removeItem(KEY)
  } catch {
    // Private mode: the choice lasts until the page is closed.
  }
  listeners.forEach((l) => l())
}

function subscribe(l: () => void) {
  listeners.add(l)
  // Another tab changed it.
  const onStorage = (e: StorageEvent) => {
    if (e.key === KEY) {
      current = read()
      l()
    }
  }
  window.addEventListener("storage", onStorage)
  return () => {
    listeners.delete(l)
    window.removeEventListener("storage", onStorage)
  }
}

export function useDensity(): Density {
  return React.useSyncExternalStore(subscribe, () => current, () => "normal")
}
