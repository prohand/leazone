import { describe, expect, it } from "vitest"
import { dayToIso, leasesLink, scopeOptions } from "./logs"

describe("DHCP log", () => {
  it("opens the leases of the right version", () => {
    expect(leasesLink("a b", false)).toBe("/dhcp/leases?scope=a%20b")
    expect(leasesLink("s6", true)).toBe("/dhcp/leases?v=6&scope=s6")
  })
  it("offers the scopes of both versions", () => {
    expect(scopeOptions([{ id: "s4", name: "lan" }], [{ id: "s6", name: "lan" }])).toEqual([
      { value: "s4", label: "lan" },
      { value: "s6", label: "lan (IPv6)" },
    ])
    expect(scopeOptions(undefined, undefined)).toEqual([])
  })
})

describe("day filter", () => {
  it("covers whole local days", () => {
    expect(dayToIso("2026-03-01")).toBe(new Date(2026, 2, 1).toISOString())
    expect(dayToIso("2026-02-28", 1)).toBe(new Date(2026, 2, 1).toISOString())
  })
  it("ignores a year of 5 digits, which date fields accept", () => {
    expect(dayToIso("20261-01-01")).toBeUndefined()
    expect(dayToIso("")).toBeUndefined()
  })
  it("every date field stops at year 9999", () => {
    const code = Object.entries(import.meta.glob("../**/*.tsx", { query: "?raw", import: "default", eager: true })) as [string, string][]
    const fields = code.flatMap(([file, text]) => (text.match(/<Input[^\n]*type="date"[^\n]*/g) ?? []).map((l) => `${file} ${l}`))
    expect(fields.length).toBeGreaterThan(0)
    for (const f of fields) expect(f).toContain("LAST_DAY")
  })
})
