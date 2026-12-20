import { describe, expect, it } from "vitest"
import { intToIp, ipToInt, normalizeMac, parseNet4, suggestRange } from "./dhcp"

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
    expect(normalizeMac("aa:bb:cc")).toBeNull()
  })
})
