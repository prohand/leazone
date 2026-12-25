import type { Lease, Reservation } from "@/api/types"
import { normalizeMac } from "./dhcp"
import { isIP } from "./net"

/*
 * Client page (/clients/:id): one device, known by its MAC address (best: it
 * does not change when the IP does) or, without DHCP, by its IP address.
 */

export type ClientKey = { kind: "mac"; mac: string } | { kind: "ip"; ip: string } | { kind: "invalid" }

/** Page address of a client: by MAC when known, else by IP. */
export function clientPath(c: { mac?: string | null; ip?: string | null }): string {
  const mac = c.mac ? normalizeMac(c.mac) : null
  return `/clients/${encodeURIComponent(mac ?? c.ip ?? "")}`
}

export function parseClientKey(id: string): ClientKey {
  const v = id.trim()
  // Same order as the server (devices.ParseID).
  if (isIP(v)) return { kind: "ip", ip: v }
  const mac = normalizeMac(v)
  if (mac) return { kind: "mac", mac }
  return { kind: "invalid" }
}

const live = (l: Lease) => l.state === "bound" || l.state === "offered"
const endTime = (l: Lease) => (l.ends ? new Date(l.ends).getTime() : 0)

/** Leases of this client (MAC, or IP), the active one first, then the most recent. */
export function clientLeases(all: Lease[], key: ClientKey): Lease[] {
  const mine = all.filter((l) =>
    key.kind === "mac" ? normalizeMac(l.mac ?? "") === key.mac : key.kind === "ip" ? l.ip === key.ip : false,
  )
  return mine.sort((a, b) => Number(live(b)) - Number(live(a)) || endTime(b) - endTime(a))
}

/** Reservation of this client: by MAC when known (the one of the lease's scope first), else by IP. */
export function clientReservation(all: Reservation[], c: { mac?: string; ip?: string; scopeId?: string }): Reservation | undefined {
  const mac = c.mac ? normalizeMac(c.mac) : null
  const mine = all.filter((r) => (mac ? normalizeMac(r.mac ?? "") === mac : !!c.ip && r.ip === c.ip))
  return mine.find((r) => r.scopeId === c.scopeId) ?? mine[0]
}

/** Most asked names in a list of queries: [name, count], biggest first. */
export function topNames(names: (string | undefined)[], max = 10): [string, number][] {
  const m = new Map<string, number>()
  for (const n of names) if (n) m.set(n, (m.get(n) ?? 0) + 1)
  return [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, max)
}
