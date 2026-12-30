import { describe, expect, it } from "vitest"
import { isCidr, isDomainName, isIP, isIPOrCidr, isIPv4, isIPv6, isServerIP, parsePort, reverseName, reverseZoneOf, urlHost } from "./net"

describe("adresses", () => {
  it("IPv4", () => {
    expect(isIPv4("192.168.1.10")).toBe(true)
    expect(isIPv4("256.1.1.1")).toBe(false)
    expect(isIPv4("01.1.1.1")).toBe(false)
    expect(isIPv4("1.1.1")).toBe(false)
  })
  it("IPv6", () => {
    expect(isIPv6("fd00::10")).toBe(true)
    expect(isIPv6("::ffff:192.0.2.1")).toBe(true)
    expect(isIPv6("1:2:3:4:5:6:7:8")).toBe(true)
    expect(isIPv6("1::2::3")).toBe(false)
    expect(isIPv6(":1:2")).toBe(false)
    expect(isIP("example.lan")).toBe(false)
  })
  it("réseaux", () => {
    expect(isCidr("10.0.0.0/8")).toBe(true)
    expect(isCidr("10.0.0.0/33")).toBe(false)
    expect(isCidr("fd00::/64")).toBe(true)
    expect(isIPOrCidr("127.0.0.1")).toBe(true)
    expect(isIPOrCidr("nginx")).toBe(false)
  })
  it("nom inverse", () => {
    expect(reverseName("192.168.1.10")).toBe("10.1.168.192.in-addr.arpa")
    expect(reverseName("fd00::1")).toBe("1.0.0.0." + "0.0.0.0.".repeat(6) + "0.0.d.f.ip6.arpa")
    expect(reverseName("x")).toBeNull()
  })
  it("hôte d'une URL", () => {
    expect(urlHost("https://[fd00::1]:8443/x")).toBe("fd00::1")
    expect(urlHost("https://[fe80::1%25eth0]:8443/x")).toBe("fe80::1%eth0")
    expect(["fe80::1%eth0", "fd00::1", "10.0.0.1"].every(isServerIP)).toBe(true)
    expect(["10.0.0.1%eth0", "fe80::1%", "%eth0", "nom"].some(isServerIP)).toBe(false)
    expect(urlHost("pas une url")).toBeNull()
  })
})

describe("port", () => {
  it("vide : port habituel ; sinon 1 à 65535", () => {
    expect(parsePort(" ")).toBe(0)
    expect(parsePort("587")).toBe(587)
    expect(parsePort("65535")).toBe(65535)
    for (const v of ["5870x", "0", "65536", "1.5", "-1", "1e3"]) expect(parsePort(v), v).toBeNull()
  })
})

describe("noms de domaine", () => {
  it("mêmes règles que dnsconf.checkHostname", () => {
    for (const ok of ["maison.lan", "Maison.LAN.", "my_lab.lan", "_tcp.a", "a-b.c", "a".repeat(63) + ".lan", "lan"]) expect(isDomainName(ok), ok).toBe(true)
    for (const ko of ["", ".", "a..b", "a.lan..", "-a.lan", "a-.lan", "é.lan", "a b.lan", "*.lan", "a".repeat(64) + ".lan"]) expect(isDomainName(ko), ko).toBe(false)
    const long = Array(4).fill("a".repeat(62)).join(".") // 251 characters
    expect(isDomainName(long + ".b")).toBe(true)
    expect(isDomainName(long + ".bc")).toBe(false)
  })
})

describe("reverseZoneOf", () => {
  it("names the zone the server creates for a network", () => {
    expect(reverseZoneOf("192.168.20.0/24")).toBe("20.168.192.in-addr.arpa")
    expect(reverseZoneOf("192.168.20.7/16")).toBe("168.192.in-addr.arpa")
    expect(reverseZoneOf("10.0.0.0/8")).toBe("10.in-addr.arpa")
    expect(reverseZoneOf("2001:db8::/32")).toBe("8.b.d.0.1.0.0.2.ip6.arpa")
    expect(reverseZoneOf("fd00::/8")).toBe("d.f.ip6.arpa")
  })
  it("is null for what the server refuses", () => {
    for (const v of ["192.168.20.0/25", "0.0.0.0/0", "fd00::/62", "::1/128", "maison.lan", "0/26.2.0.192.in-addr.arpa"]) expect(reverseZoneOf(v)).toBeNull()
  })
})
