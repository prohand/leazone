import type { Lease, Reservation, Scope } from "@/api/types"
import { intToIp, ipToInt, parseNet4 } from "./dhcp"
import { t } from "./i18n"

/*
 * Address map of a DHCP scope: one cell per IPv4 address of its network (or of
 * its range when the network is too big to draw), with what each one is.
 */

export type CellKind =
  | "network" // network or broadcast address
  | "gateway"
  | "outside" // in the network, out of the dynamic range (fixed IPs live here)
  | "excluded"
  | "free"
  | "reserved" // reserved, no active lease right now
  | "bound"
  | "offered"
  | "declined" // conflict: the address answered, or a client refused it

export type Cell = {
  ip: string
  n: number
  kind: CellKind
  lease?: Lease
  reservation?: Reservation
}

export const cellLabel: Record<CellKind, string> = {
  network: t("Réseau / diffusion"),
  gateway: t("Passerelle"),
  outside: t("Hors plage"),
  excluded: t("Exclue"),
  free: t("Libre"),
  reserved: t("Réservée (inactive)"),
  bound: t("Bail actif"),
  offered: t("Offerte"),
  declined: t("Conflit"),
}

/** Order of the legend. */
export const cellKinds: CellKind[] = ["bound", "offered", "reserved", "free", "declined", "excluded", "outside", "gateway", "network"]

/** Largest number of cells drawn (a /20). Bigger networks show their range only, then are cut. */
export const MAX_CELLS = 4096

export type ScopeMap = { cells: Cell[]; first: number; truncated: boolean; counts: Record<CellKind, number> }

export function buildScopeMap(scope: Scope, leases: Lease[], reservations: Reservation[]): ScopeMap | null {
  const net = parseNet4(scope.network ?? "")
  const rs = ipToInt(scope.rangeStart ?? "")
  const re = ipToInt(scope.rangeEnd ?? "")
  if (!net || rs === null || re === null) return null

  let first = net.base
  let last = net.broadcast
  if (net.size > MAX_CELLS) {
    // Too big to draw whole: the dynamic range only, starting on a row boundary.
    first = rs - (rs % 32)
    last = re
  }
  const truncated = last - first + 1 > MAX_CELLS
  if (truncated) last = first + MAX_CELLS - 1

  const gw = ipToInt(scope.gateway ?? "")
  const excl = (scope.exclusions ?? [])
    .map((x) => [ipToInt(x.start), ipToInt(x.end)] as const)
    .filter((x): x is readonly [number, number] => x[0] !== null && x[1] !== null)
  const live = new Map<number, Lease>()
  for (const l of leases) {
    if (l.scopeId !== scope.id) continue
    const v = ipToInt(l.ip ?? "")
    if (v === null) continue
    if (l.state === "bound" || l.state === "offered" || l.state === "declined") {
      // An active lease wins over a declined marker for the same address.
      const prev = live.get(v)
      if (!prev || prev.state === "declined") live.set(v, l)
    }
  }
  const res = new Map<number, Reservation>()
  for (const r of reservations) {
    const v = ipToInt(r.ip ?? "")
    if (v !== null && r.scopeId === scope.id) res.set(v, r)
  }

  const counts = Object.fromEntries(cellKinds.map((k) => [k, 0])) as Record<CellKind, number>
  const cells: Cell[] = []
  for (let n = first; n <= last; n++) {
    const lease = live.get(n)
    const reservation = res.get(n)
    let kind: CellKind
    if (n === net.base || n === net.broadcast) kind = "network"
    else if (n === gw) kind = "gateway"
    else if (lease) kind = lease.state === "declined" ? "declined" : (lease.state as "bound" | "offered")
    else if (reservation) kind = "reserved"
    else if (n < rs || n > re) kind = "outside"
    else if (excl.some(([a, b]) => n >= a && n <= b)) kind = "excluded"
    else kind = "free"
    counts[kind]++
    cells.push({ ip: intToIp(n), n, kind, lease, reservation })
  }
  return { cells, first, truncated, counts }
}

/** Text searched by the map filter. */
export function cellText(c: Cell): string {
  return [c.ip, c.lease?.mac, c.lease?.hostname, c.lease?.dnsName, c.reservation?.mac, c.reservation?.hostname, c.reservation?.description]
    .filter(Boolean)
    .join(" ")
    .toLowerCase()
}
