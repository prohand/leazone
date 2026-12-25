import { describe, expect, it } from "vitest"
import type { Lease, Reservation } from "@/api/types"
import { clientLeases, clientPath, clientReservation, parseClientKey, topNames } from "./clients"

describe("fiche client", () => {
  it("adresse de la page", () => {
    expect(clientPath({ mac: "AA-BB-CC-DD-EE-FF", ip: "10.0.0.5" })).toBe("/clients/aa%3Abb%3Acc%3Add%3Aee%3Aff")
    expect(clientPath({ ip: "10.0.0.5" })).toBe("/clients/10.0.0.5")
  })
  it("clé", () => {
    expect(parseClientKey("aa:bb:cc:dd:ee:ff")).toEqual({ kind: "mac", mac: "aa:bb:cc:dd:ee:ff" })
    expect(parseClientKey("fd00::5")).toEqual({ kind: "ip", ip: "fd00::5" })
    // As many digits as a MAC address.
    for (const ip of ["192.168.178.123", "100.100.100.100", "fe80::aabb:ccdd", "fd00::1234:5678", "2001:db8::12:345"])
      expect(parseClientKey(decodeURIComponent(clientPath({ ip }).slice("/clients/".length)))).toEqual({ kind: "ip", ip })
    expect(parseClientKey("<script>")).toEqual({ kind: "invalid" })
  })
  it("baux du client, l'actif d'abord", () => {
    const all = [
      { mac: "aa:bb:cc:dd:ee:ff", ip: "10.0.0.4", state: "expired", ends: "2026-01-02T00:00:00Z" },
      { mac: "AA:BB:CC:DD:EE:FF", ip: "10.0.0.5", state: "bound", ends: "2026-01-01T00:00:00Z" },
      { mac: "11:22:33:44:55:66", ip: "10.0.0.6", state: "bound" },
    ] as Lease[]
    expect(clientLeases(all, parseClientKey("aa:bb:cc:dd:ee:ff")).map((l) => l.ip)).toEqual(["10.0.0.5", "10.0.0.4"])
    expect(clientLeases(all, { kind: "ip", ip: "10.0.0.6" })).toHaveLength(1)
  })
  it("domaines les plus demandés", () => {
    expect(topNames(["b", "a", "b", undefined, "c", "a", "b"], 2)).toEqual([
      ["b", 3],
      ["a", 2],
    ])
  })
})

describe("réservation du client", () => {
  const all = [
    { mac: "aa:bb:cc:dd:ee:ff", ip: "10.0.0.4", scopeId: "a" },
    { mac: "AA:BB:CC:DD:EE:FF", ip: "10.0.1.4", scopeId: "b" },
    { clientId: "01:02", ip: "10.0.0.9", scopeId: "a" },
  ] as Reservation[]
  it("par MAC, celle de l'étendue du bail d'abord", () => {
    expect(clientReservation(all, { mac: "aa:bb:cc:dd:ee:ff" })?.ip).toBe("10.0.0.4")
    expect(clientReservation(all, { mac: "aa:bb:cc:dd:ee:ff", scopeId: "b" })?.ip).toBe("10.0.1.4")
  })
  it("par IP sans MAC", () => {
    expect(clientReservation(all, { ip: "10.0.0.9" })?.clientId).toBe("01:02")
    expect(clientReservation(all, {})).toBeUndefined()
  })
})
