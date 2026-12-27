import { describe, expect, it } from "vitest"
import { axisWidth, bandLine } from "./chart-path"

const x = (i: number) => i
const y = (v: number) => v

describe("bandLine", () => {
  it("draws nothing for a band that is empty everywhere", () => {
    expect(bandLine([[10, 10], [50, 50], [20, 20]], 1, x, y)).toBe("")
  })
  it("draws only the part where the band has a value", () => {
    // Values of the second band: 0, 0, 5, 0, 0.
    const tops = [[1, 1], [1, 1], [1, 6], [1, 1], [1, 1]]
    expect(bandLine(tops, 1, x, y)).toBe("M1.0,1.0L2.0,6.0L3.0,1.0")
  })
  it("always draws the first band", () => {
    expect(bandLine([[0, 0], [0, 0]], 0, x, y)).toBe("M0.0,0.0L1.0,0.0")
  })
})

describe("axisWidth", () => {
  it("grows with the longest label", () => {
    expect(axisWidth(["0", "10 k"])).toBe(48)
    expect(axisWidth(["0 ms", "0,08 ms"])).toBeGreaterThan(55)
    expect(axisWidth([])).toBe(48)
  })
})
