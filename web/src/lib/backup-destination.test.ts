import { describe, expect, it } from "vitest"
import { followHost } from "./backup-destination"

const saved = { host: "nas", port: "22", hostKey: "ssh-ed25519 AAAA", user: "leazone" }

describe("clé du serveur SFTP et adresse", () => {
  it("un autre serveur ou port oublie la clé confirmée", () => {
    expect(followHost({ ...saved, host: "nas2" }, saved, saved).hostKey).toBe("")
    expect(followHost({ ...saved, port: "2222" }, saved, saved).hostKey).toBe("")
  })
  it("l'adresse enregistrée retrouve sa clé", () => {
    const other = { ...saved, host: "nas2", hostKey: "" }
    expect(followHost({ ...other, host: "nas" }, other, saved)).toEqual(saved)
  })
  it("les autres champs et une clé confirmée sur place ne changent rien", () => {
    expect(followHost({ ...saved, user: "bob" }, saved, saved).hostKey).toBe(saved.hostKey)
    const other = { ...saved, host: "nas2", hostKey: "" }
    expect(followHost({ ...other, hostKey: "ssh-ed25519 BBBB" }, other, saved).hostKey).toBe("ssh-ed25519 BBBB")
  })
})
