import { describe, expect, it } from "vitest"
import type { Lease } from "@/api/types"
import { checkOptionValue, countLabel, formatPercent, intToIp, ipToInt, leaseLeft, leaseMatches, normalizeClientId, normalizeMac, ownDdnsDomain, parseNet4, suggestRange, withFreeIp } from "./dhcp"
import { formatLatency } from "./dns"

describe("DHCP", () => {
  it("IP <-> nombre", () => {
    const n = ipToInt("10.0.1.2")
    expect(n).toBe(0x0a000102)
    expect(intToIp(n!)).toBe("10.0.1.2")
    expect(ipToInt("10.0.1")).toBeNull()
  })
  it("réseau", () => {
    const n = parseNet4("192.168.20.5/24")!
    expect(intToIp(n.base)).toBe("192.168.20.0")
    expect(intToIp(n.broadcast)).toBe("192.168.20.255")
    expect(n.size).toBe(256)
    expect(parseNet4("192.168.20.0/40")).toBeNull()
  })
  it("plage proposée", () => {
    expect(suggestRange("192.168.20.0/24")).toEqual({ start: "192.168.20.100", end: "192.168.20.199" })
  })
  it("MAC", () => {
    expect(normalizeMac("AA-BB-CC-DD-EE-FF")).toBe("aa:bb:cc:dd:ee:ff")
    expect(normalizeMac("aabb.ccdd.eeff")).toBe("aa:bb:cc:dd:ee:ff")
    expect(normalizeMac("AABBCCDDEEFF")).toBe("aa:bb:cc:dd:ee:ff")
    expect(normalizeMac("aa:bb:cc")).toBeNull()
    for (const ip of ["192.168.178.123", "fe80::aabb:ccdd", "fd00::1234:5678"]) expect(normalizeMac(ip), ip).toBeNull()
  })
  it("identifiant client : mêmes règles que dhcpconf.NormalizeHex", () => {
    for (const v of ["01:AA:bb", "01-aa-bb", "01 aa bb", " 01aabb "]) expect(normalizeClientId(v), v).toBe("01:aa:bb")
    expect(normalizeClientId("01")).toBe("01")
    expect(normalizeClientId("ab".repeat(255))).not.toBeNull()
    for (const v of ["", "1", "0g", ":", "ab".repeat(256)]) expect(normalizeClientId(v), v).toBeNull()
  })
  it("prochaine IP libre : une réponse en retard ne va pas dans une autre étendue", () => {
    const f = { scopeId: "a", ip: "10.0.0.9", hostname: "nas" }
    expect(withFreeIp(f, "a", "10.0.0.20")).toEqual({ ...f, ip: "10.0.0.20" })
    expect(withFreeIp(f, "b", "10.1.0.20")).toBe(f)
    expect(withFreeIp(f, "a", undefined)).toBe(f)
  })
  it("domaine DNS d'une étendue : vide quand il suit celui de l'étendue", () => {
    expect(ownDdnsDomain({ domain: "maison.lan", ddnsDomain: "maison.lan" })).toBe("")
    expect(ownDdnsDomain({ domain: "Maison.lan", ddnsDomain: "maison.lan" })).toBe("")
    expect(ownDdnsDomain({ domain: "maison.lan", ddnsDomain: "invites.lan" })).toBe("invites.lan")
    expect(ownDdnsDomain({ domain: "", ddnsDomain: "invites.lan" })).toBe("invites.lan")
    expect(ownDdnsDomain({})).toBe("")
  })
})

describe("textes et recherche DHCP", () => {
  it("singulier pour 0 et 1", () => {
    expect(countLabel(0, "réponse", "réponses")).toBe("0 réponse")
    expect(countLabel(1, "réponse", "réponses")).toBe("1 réponse")
    expect(countLabel(2, "réponse", "réponses")).toBe("2 réponses")
  })
  it("décimales dans la langue de l'interface", () => {
    expect(formatPercent(4.25)).toMatch(/^4,[23] %$/)
    expect(formatPercent(42.4)).toBe("42 %")
    expect(formatLatency(1.2)).toBe("1,2 ms")
    expect(formatLatency(38.4)).toBe("38 ms")
  })
  it("baux : mêmes lignes que la recherche du tableau", () => {
    const l = { ip: "192.168.20.5", mac: "aa:bb:cc:dd:ee:ff", hostname: "Télé", state: "bound", scopeName: "IOT", vlanId: 20, servedBy: "n2" } as Lease
    for (const q of ["", " tele ", "actif", "iot 20", "dd:ee", "20.5"]) expect(leaseMatches(l, q, false), q).toBe(true)
    expect(leaseMatches(l, "libéré", false)).toBe(false)
    // The node column only exists in a cluster.
    expect(leaseMatches(l, "n2", false)).toBe(false)
    expect(leaseMatches(l, "n2", true)).toBe(true)
  })
})

describe("temps restant d'un bail", () => {
  const start = "2026-01-01T00:00:00Z"
  const end = "2026-01-02T00:00:00Z"
  it("de 100 % à 0 %", () => {
    expect(leaseLeft(start, end, Date.parse(start))).toBe(100)
    expect(leaseLeft(start, end, Date.parse("2026-01-01T18:00:00Z"))).toBe(25)
    expect(leaseLeft(start, end, Date.parse("2026-01-03T00:00:00Z"))).toBe(0)
    // Clock of the browser late.
    expect(leaseLeft(start, end, Date.parse("2025-12-31T00:00:00Z"))).toBe(100)
  })
  it("sans dates utilisables", () => {
    expect(leaseLeft(undefined, end)).toBeNull()
    expect(leaseLeft(end, start)).toBeNull()
  })
})

describe("valeur d'une option", () => {
  it("mêmes règles que dhcpconf.Option.Encode", () => {
    for (const v of ["true", "TRUE", "1", "oui", "false", "0", "Non", " true "]) expect(checkOptionValue("bool", v), v).toBeUndefined()
    for (const v of ["yes", "2", "vrai"]) expect(checkOptionValue("bool", v), v).toBeDefined()
    for (const v of ["01:02:0a", "01-02-0A", "01 02 0a", "01020a", "0a"]) expect(checkOptionValue("hex", v), v).toBeUndefined()
    for (const v of ["1", "01:0", "1g", ":", "0x01", "01,02"]) expect(checkOptionValue("hex", v), v).toBeDefined()
    expect(checkOptionValue("hex", "ab".repeat(255))).toBeUndefined()
    expect(checkOptionValue("hex", "ab".repeat(256))).toBeDefined()
  })
})
