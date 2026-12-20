import { describe, expect, it } from "vitest"
import { deltaPct, deltaPts } from "./common"

describe("écart avec la période d'avant", () => {
  it("en pourcentage", () => {
    expect(deltaPct(120, 100, "up")).toEqual({ value: 20, unit: "pct", good: "up" })
    expect(deltaPct(50, 0)).toBeNull() // nothing to compare with
    expect(deltaPct(undefined, 10)).toBeNull()
  })
  it("en points", () => {
    expect(deltaPts(30, 100, 20, 100, "down")?.value).toBeCloseTo(10)
    expect(deltaPts(30, 100, 20, 0)).toBeNull()
  })
})
