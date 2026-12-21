/*
 * Is the Leazone server reachable? The API client reports each answer: a
 * network error (or a 502/503/504 from a reverse proxy) marks the server
 * unreachable, any other answer marks it reachable again. The banner
 * (components/offline-banner) reads this state and probes /health.
 */

type State = { offline: boolean; since: number }

let state: State = { offline: false, since: 0 }
const listeners = new Set<() => void>()

function set(next: State) {
  state = next
  for (const l of listeners) l()
}

export function reportUnreachable() {
  if (!state.offline) set({ offline: true, since: Date.now() })
}

export function reportReachable() {
  if (state.offline) set({ offline: false, since: Date.now() })
}

/** Status codes a reverse proxy sends when Leazone is down. */
export function isGatewayDown(status: number): boolean {
  return status === 502 || status === 503 || status === 504
}

export function subscribe(l: () => void): () => void {
  listeners.add(l)
  return () => listeners.delete(l)
}

export function getConnectivity(): State {
  return state
}

/** Asks /health (no session needed). True when the server answers within 10 s. */
export async function probe(): Promise<boolean> {
  try {
    const res = await fetch("/health", { cache: "no-store", credentials: "same-origin", signal: AbortSignal.timeout(10_000) })
    if (isGatewayDown(res.status)) return false
    reportReachable()
    return true
  } catch {
    return false
  }
}
