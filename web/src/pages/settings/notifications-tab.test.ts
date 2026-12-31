import { describe, expect, it } from "vitest"
import { keepsSecret, withSecurity, type ChannelForm } from "./notifications-tab"

const channel = (patch: Partial<ChannelForm>): ChannelForm => ({
  key: "k", id: "c", type: "ntfy", name: "n", enabled: true, url: "https://ntfy.sh", header: "", topic: "alertes", host: "", port: "",
  security: "starttls", username: "", from: "", to: "", protocol: "udp", secret: "", secretSet: true, clearSecret: false, masked: false,
  ...patch,
})

describe("canal de notification", () => {
  it("ne promet pas de garder le secret quand le serveur ou le compte change", () => {
    const ntfy = channel({})
    expect(keepsSecret(channel({ topic: "autre" }), ntfy)).toBe(true)
    expect(keepsSecret(channel({ url: "https://ntfy.exemple.fr" }), ntfy)).toBe(false)
    const mail = channel({ type: "email", url: "", host: "smtp.exemple.fr", port: "587", username: "u" })
    expect(keepsSecret({ ...mail, port: "" }, mail)).toBe(true)
    expect(keepsSecret({ ...mail, username: "v" }, mail)).toBe(false)
    expect(keepsSecret({ ...mail, clearSecret: true }, mail)).toBe(false)
  })
  it("suit le port habituel du chiffrement, pas un port choisi", () => {
    expect(withSecurity({ port: "587", security: "starttls" }, "tls")).toEqual({ port: "465", security: "tls" })
    expect(withSecurity({ port: "2525", security: "starttls" }, "tls")).toEqual({ port: "2525", security: "tls" })
    expect(withSecurity({ port: "", security: "starttls" }, "none")).toEqual({ port: "", security: "none" })
  })
})
