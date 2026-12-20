import { describe, expect, it } from "vitest"
import type { Lease, Reservation, Scope } from "@/api/types"
import { buildScopeMap, cellText, MAX_CELLS } from "./ipmap"

const scope = {
  id: "s1",
  network: "10.0.0.0/24",
  rangeStart: "10.0.0.100",
  rangeEnd: "10.0.0.199",
  gateway: "10.0.0.1",
  exclusions: [{ start: "10.0.0.150", end: "10.0.0.151" }],
} as Scope

const lease = (ip: string, state: Lease["state"], mac = "aa:bb:cc:00:00:01") => ({ scopeId: "s1", ip, state, mac, hostname: "pc" }) as Lease

describe("carte d'une étendue", () => {
  it("une case par adresse, avec son état", () => {
    const leases = [lease("10.0.0.100", "bound"), lease("10.0.0.101", "offered"), lease("10.0.0.102", "declined"), lease("10.0.0.103", "expired")]
    const res = [{ scopeId: "s1", ip: "10.0.0.20", mac: "aa:bb:cc:00:00:09", hostname: "nas" } as Reservation]
    const m = buildScopeMap(scope, leases, res)!
    expect(m.cells).toHaveLength(256)
    const kind = (ip: string) => m.cells.find((c) => c.ip === ip)?.kind
    expect(kind("10.0.0.0")).toBe("network")
    expect(kind("10.0.0.255")).toBe("network")
    expect(kind("10.0.0.1")).toBe("gateway")
    expect(kind("10.0.0.20")).toBe("reserved")
    expect(kind("10.0.0.50")).toBe("outside")
    expect(kind("10.0.0.100")).toBe("bound")
    expect(kind("10.0.0.101")).toBe("offered")
    expect(kind("10.0.0.102")).toBe("declined")
    expect(kind("10.0.0.103")).toBe("free") // expired lease: free again
    expect(kind("10.0.0.150")).toBe("excluded")
    expect(m.counts.free).toBe(100 - 3 - 2)
    expect(cellText(m.cells[20])).toContain("nas")
  })
  it("un bail actif l'emporte sur un conflit à la même adresse", () => {
    const m = buildScopeMap(scope, [lease("10.0.0.100", "declined"), lease("10.0.0.100", "bound")], [])!
    expect(m.cells[100].kind).toBe("bound")
  })
  it("grand réseau : la plage seulement, coupée au maximum", () => {
    const big = { ...scope, network: "10.0.0.0/8", rangeStart: "10.1.0.10", rangeEnd: "10.9.0.0", gateway: "10.0.0.1", exclusions: [] } as Scope
    const m = buildScopeMap(big, [], [])!
    expect(m.truncated).toBe(true)
    expect(m.cells).toHaveLength(MAX_CELLS)
    expect(m.cells[0].ip).toBe("10.1.0.0") // row boundary
  })
  it("étendue illisible", () => {
    expect(buildScopeMap({ ...scope, network: "x" } as Scope, [], [])).toBeNull()
  })
})
