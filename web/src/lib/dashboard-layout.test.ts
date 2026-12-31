import { describe, expect, it } from "vitest"
import { defaultLayout, isDefaultLayout, moveBlock, normalizeLayout, toggleBlock } from "./dashboard-layout"

describe("tableau de bord personnalisable", () => {
  it("nettoie une disposition enregistrée", () => {
    expect(normalizeLayout(null)).toEqual(defaultLayout)
    const l = normalizeLayout({ order: ["tops", "nope", "tops", "kpis"], hidden: ["chart", "x", "chart"] })
    // Missing blocks come back after their default predecessor.
    expect(l.order).toEqual(["tops", "kpis", "chart", "dhcp", "types", "forwarders", "leases", "cluster", "blocked"])
    expect(l.hidden).toEqual(["chart"])
  })
  it("un bloc détaché d'un autre reste caché avec lui", () => {
    // Stored by an older version: "types" also held the forwarders.
    const old = { order: ["kpis", "chart", "tops", "types", "dhcp"], hidden: ["types"] }
    expect(normalizeLayout(old).hidden).toEqual(["types", "forwarders"])
    // Shown again since, on its own.
    expect(normalizeLayout({ order: defaultLayout.order, hidden: ["types"] }).hidden).toEqual(["types"])
  })
  it("déplace et cache", () => {
    let l = moveBlock(defaultLayout, "chart", -1)
    expect(l.order.slice(0, 2)).toEqual(["chart", "kpis"])
    expect(moveBlock(l, "chart", -1)).toBe(l) // already first
    l = toggleBlock(l, "types", false)
    expect(l.hidden).toEqual(["types"])
    expect(isDefaultLayout(l)).toBe(false)
    l = toggleBlock(moveBlock(l, "chart", 1), "types", true)
    expect(isDefaultLayout(l)).toBe(true)
  })
})
