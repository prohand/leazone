import { describe, expect, it } from "vitest"
import { defaultLayout, isDefaultLayout, moveBlock, normalizeLayout, toggleBlock } from "./dashboard-layout"

describe("tableau de bord personnalisable", () => {
  it("nettoie une disposition enregistrée", () => {
    expect(normalizeLayout(null)).toEqual(defaultLayout)
    const l = normalizeLayout({ order: ["tops", "nope", "tops", "kpis"], hidden: ["chart", "x", "chart"] })
    // Missing blocks come back after their default predecessor.
    expect(l.order).toEqual(["tops", "types", "dhcp", "kpis", "chart"])
    expect(l.hidden).toEqual(["chart"])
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
