import type { Lease } from "@/api/types"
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
  const mac = normalizeMac(v)
  if (mac) return { kind: "mac", mac }
  if (isIP(v)) return { kind: "ip", ip: v }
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

/** Most asked names in a list of queries: [name, count], biggest first. */
export function topNames(names: (string | undefined)[], max = 10): [string, number][] {
  const m = new Map<string, number>()
  for (const n of names) if (n) m.set(n, (m.get(n) ?? 0) + 1)
  return [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, max)
}
