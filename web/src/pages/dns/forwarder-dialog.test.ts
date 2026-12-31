import { describe, expect, it } from "vitest"
import type { Forwarder } from "@/api/types"
import { toForm, toInput, validate } from "./forwarder-dialog"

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
  it("DoH : enregistrer sans rien changer garde le nom TLS et le port", () => {
    const url = "https://10.0.0.5/dns-query"
    const f = { ...doh(url, "10.0.0.5"), tlsServerName: "dns.corp.lan", port: 8443 }
    expect(toForm(f)).toMatchObject({ tlsServerName: "dns.corp.lan", port: "8443" })
    expect(toInput(toForm(f), f)).toMatchObject({ tlsServerName: "dns.corp.lan", port: 8443 })
    // Those taken from the URL follow it: the form shows them empty.
    for (const [u, name, port] of [
      [url, "10.0.0.5", 443],
      ["https://dns.corp.lan:8443/q", "dns.corp.lan", 8443],
      ["https://[2606:4700:4700:0:0:0:0:1111]/dns-query", "2606:4700:4700:0:0:0:0:1111", 443],
      ["https://[fe80::1%25eth0]/dns-query", "fe80::1%eth0", 443],
    ] as const) {
      const d = { ...doh(u, "10.0.0.5"), tlsServerName: name, port }
      expect(toForm(d)).toMatchObject({ tlsServerName: "", port: "" })
      expect(toInput(toForm(d), d)).toMatchObject({ tlsServerName: "", dohUrl: u })
      expect(toInput(toForm(d), d).port).toBeUndefined()
      expect(validate(toForm(d))).toEqual({})
    }
  })
  it("adresse de lien local : avec son interface, comme le serveur", () => {
    const f: Forwarder = { id: "f", domain: "", protocol: "udp", address: "fe80::1%eth0", port: 53, enabled: true, position: 0 }
    expect(validate(toForm(f))).toEqual({})
    expect(toInput(toForm(f), f).address).toBe("fe80::1%eth0")
    expect(validate({ ...toForm(f), address: "10.0.0.1%eth0" }).address).toBeTruthy()
    expect(validate({ ...toForm(f), address: "fe80::1%" }).address).toBeTruthy()
  })
  it("un autre domaine : en dernier dans son nouveau groupe", () => {
    const f = doh("https://9.9.9.9/dns-query", "9.9.9.9")
    expect(toInput(toForm(f), f).position).toBe(1)
    expect(toInput({ ...toForm(f), domain: "corp.lan" }, f).position).toBeUndefined()
  })
})

it("redirecteur conditionnel : « / » seulement dans une zone inverse", () => {
  const errors = (domain: string) => validate(toForm({ id: "f", domain, protocol: "udp", address: "10.0.0.1", port: 53, enabled: true, position: 0 }))
  expect(errors("0/26.2.0.192.in-addr.arpa")).toEqual({})
  expect(errors("corp/a.local")).toHaveProperty("domain")
  expect(errors("/26.2.0.192.in-addr.arpa")).toHaveProperty("domain")
})
