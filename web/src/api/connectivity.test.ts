import { afterEach, describe, expect, it, vi } from "vitest"
import { getConnectivity, isGatewayDown, probe, reportReachable, reportUnreachable, subscribe } from "./connectivity"

afterEach(() => {
  reportReachable()
  vi.unstubAllGlobals()
})

describe("serveur joignable ?", () => {
  it("passe hors ligne puis revient, en prévenant les abonnés", () => {
    let calls = 0
    const stop = subscribe(() => calls++)
    reportUnreachable()
    const since = getConnectivity().since
    reportUnreachable() // already offline: same state
    expect(getConnectivity()).toMatchObject({ offline: true, since })
    reportReachable()
    expect(getConnectivity().offline).toBe(false)
    expect(calls).toBe(2)
    stop()
  })
  it("codes d'un reverse proxy", () => {
    expect([502, 503, 504].every(isGatewayDown)).toBe(true)
    expect(isGatewayDown(500)).toBe(false)
  })
  it("sonde /health", async () => {
    reportUnreachable()
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")))
    expect(await probe()).toBe(false)
    expect(getConnectivity().offline).toBe(true)
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ status: 503 }))
    expect(await probe()).toBe(false)
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ status: 200 }))
    expect(await probe()).toBe(true)
    expect(getConnectivity().offline).toBe(false)
  })
})
