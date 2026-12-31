import { describe, expect, it } from "vitest"
import { algorithmLabel, dsAlgorithm, isOldAlgorithm } from "./dnssec"

describe("dnssec", () => {
  it("reads the algorithm of a DS record", () => {
    expect(dsAlgorithm("maison.example.\t3600\tIN\tDS\t12345 14 2 ABCDEF")).toBe(14)
    expect(dsAlgorithm("ds.example. 3600 IN DS 14 13 2 ABCDEF")).toBe(13)
    expect(dsAlgorithm("")).toBeUndefined()
  })
  it("names the algorithms and tells the old ones", () => {
    expect([13, 14, 15].map((a) => [algorithmLabel(a), isOldAlgorithm(a)])).toEqual([
      ["ECDSA P-256", true],
      ["ECDSA P-384", false],
      ["Ed25519", true],
    ])
  })
})
