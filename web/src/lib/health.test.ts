import { describe, expect, it } from "vitest"
import type { Dashboard } from "@/api/types"
import { healthItems, healthSummary } from "./health"

const fine = {
  setup: { dnsListeners: [{ address: "10.0.0.1:53", protocol: "udp", state: "listening" }], selfSignedCertificate: false },
  forwarders: [{ id: "a", healthy: true }, { id: "b", healthy: true }],
  dhcp: { scopes: [{ id: "s", percent: 10, alert: false }] },
  ha: null,
} as unknown as Dashboard
const tones = (d: Partial<Record<keyof Dashboard, unknown>>) =>
  Object.fromEntries(healthItems({ ...fine, ...d } as Dashboard).map((i) => [i.id, i.tone]))

describe("état du serveur", () => {
  it("tout va bien", () => {
    expect(tones({})).toEqual({ dns: "ok", forwarders: "ok", dhcp: "ok", certificate: "ok" })
    expect(healthSummary(healthItems(fine))).toMatchObject({ tone: "ok", title: "Tout fonctionne" })
  })
  it("redirecteurs : un en panne, tous en panne, aucun", () => {
    expect(tones({ forwarders: [{ healthy: true }, { healthy: false }] }).forwarders).toBe("warning")
    expect(tones({ forwarders: [{ healthy: false }] }).forwarders).toBe("error")
    expect(tones({ forwarders: [] }).forwarders).toBe("warning")
    expect(tones({ forwarders: [], setup: { recursive: true } }).forwarders).toBe("ok")
  })
  it("DNS : une écoute en erreur, ou aucune", () => {
    expect(tones({ setup: { dnsListeners: [{ state: "listening" }, { state: "error" }] } }).dns).toBe("error")
    expect(tones({ setup: { dnsListeners: [] } }).dns).toBe("warning")
  })
  it("DHCP : pas d'étendue n'est pas un problème", () => {
    expect(tones({ dhcp: { scopes: [] } }).dhcp).toBe("off")
    expect(tones({ dhcp: { scopes: [{ percent: 95, alert: true }] } }).dhcp).toBe("warning")
  })
  it("cluster : seul le primaire juge le témoin", () => {
    const ha = { role: "secondary", peerOnline: true, witnessMode: "container", witnessReachable: false, witnessChecked: false, gaps: 0 }
    expect(tones({ ha }).cluster).toBe("ok")
    expect(tones({ ha: { ...ha, role: "primary" } }).cluster).toBe("warning")
    expect(tones({ ha: { ...ha, gaps: 2 } }).cluster).toBe("warning")
    expect(tones({ ha: { ...ha, peerOnline: false } }).cluster).toBe("error")
  })
  it("compte les points à regarder", () => {
    const d = { ...fine, forwarders: [{ healthy: false }], setup: { ...fine.setup, selfSignedCertificate: true } } as unknown as Dashboard
    expect(healthSummary(healthItems(d))).toEqual({ tone: "error", title: "2 points à regarder", text: "Un service est en panne" })
  })
})
