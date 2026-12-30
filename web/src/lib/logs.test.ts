import { describe, expect, it } from "vitest"
import { leasesLink, scopeOptions } from "./logs"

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
