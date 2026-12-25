import { describe, expect, it } from "vitest"
import type { Forwarder } from "@/api/types"
import { toForm, toInput } from "./forwarder-dialog"

const doh = (dohUrl: string, address: string): Forwarder => ({ id: "f", domain: "", protocol: "doh", dohUrl, address, enabled: true, position: 1 })

describe("redirecteur", () => {
  it("DoH : l'adresse suit l'IP de l'URL", () => {
    const f = doh("https://9.9.9.9/dns-query", "9.9.9.9")
    expect(toInput({ ...toForm(f), dohUrl: "https://1.1.1.1/dns-query" }, f).address).toBe("1.1.1.1")
    expect(toInput({ ...toForm(f), dohUrl: "https://[2606:4700:4700::1111]/dns-query" }, f).address).toBe("2606:4700:4700::1111")
    // A name now: the old IP is not its address.
    expect(toInput({ ...toForm(f), dohUrl: "https://dns.google/dns-query" }, f).address).toBeUndefined()
    const named = doh("https://dns.quad9.net/dns-query", "9.9.9.9")
    expect(toInput(toForm(named), named).address).toBe("9.9.9.9")
  })
  it("un autre domaine : en dernier dans son nouveau groupe", () => {
    const f = doh("https://9.9.9.9/dns-query", "9.9.9.9")
    expect(toInput(toForm(f), f).position).toBe(1)
    expect(toInput({ ...toForm(f), domain: "corp.lan" }, f).position).toBeUndefined()
  })
})
