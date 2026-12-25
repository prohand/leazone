import { describe, expect, it } from "vitest"
import { witnessOf, witnessValue } from "./witness"

describe("témoin du cluster", () => {
  // Stored value, what the form shows, what the form sends (the server adds the default port to an IP alone).
  const cases: [string, string, string][] = [
    ["https://192.168.1.4:7443", "192.168.1.4", "192.168.1.4"],
    ["https://192.168.1.4:8443", "192.168.1.4:8443", "https://192.168.1.4:8443"],
    ["https://192.168.1.4:443", "192.168.1.4:443", "https://192.168.1.4:443"],
    ["https://[fd00::5]:7443", "fd00::5", "fd00::5"],
    ["https://[fd00::5]:8443", "[fd00::5]:8443", "https://[fd00::5]:8443"],
    ["https://[2001:db8:1:2:3:4:5:6]:7443", "2001:db8:1:2:3:4:5:6", "2001:db8:1:2:3:4:5:6"],
    ["https://[2001:db8:1:2:3:4:5:6]:8443", "[2001:db8:1:2:3:4:5:6]:8443", "https://[2001:db8:1:2:3:4:5:6]:8443"],
    ["https://temoin.lan:7443", "temoin.lan:7443", "https://temoin.lan:7443"],
    ["ping:192.168.1.1,fd00::1", "192.168.1.1, fd00::1", "ping:192.168.1.1,fd00::1"],
    ["", "", ""],
  ]
  it("chaque adresse enregistrée peut être renvoyée telle quelle", () => {
    for (const [stored, shown, sent] of cases) {
      const f = witnessOf(stored)
      expect(f.ip, stored).toBe(shown)
      expect(witnessValue(f.kind, f.ip), stored).toBe(sent)
    }
  })
  it("autres façons de la saisir", () => {
    expect(witnessValue("container", " [fd00::5] ")).toBe("fd00::5")
    expect(witnessValue("container", "https://[fd00::5]:8443")).toBe("https://[fd00::5]:8443")
    // Not an IP: left to the server, which refuses it.
    expect(witnessValue("container", "192.168.1")).toBe("192.168.1")
  })
})
