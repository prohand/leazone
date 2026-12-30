import { describe, expect, it } from "vitest"
import { ApiError } from "@/api/client"
import { changeTitle, entryTitle, fieldName, formatValue, sortFields, undoErrorMessage } from "./history"

describe("historique", () => {
  it("nomme les actions et les annulations", () => {
    expect(entryTitle({ action: "dns.zone.create" })).toBe("Zone créée")
    expect(entryTitle({ action: "autre.action" })).toBe("autre.action")
    expect(entryTitle({ action: "history.undo", undid: { action: "dns.zone.delete", target: "a.lan", count: 1, revert: false } })).toBe("Annulation : Zone supprimée")
    expect(entryTitle({ action: "history.revert", undid: { action: "dns.zone.delete", target: "a.lan", count: 3, revert: true } })).toContain("3 modifications")
  })
  it("traduit les codes d'action dans les refus du serveur", () => {
    const err = new ApiError({ type: "urn:leazone:conflict", status: 409, detail: "Impossible d'annuler la modification « dns.record.update » (www) : « bizarre »." })
    expect(undoErrorMessage(err)).toBe("Impossible d'annuler la modification « Enregistrement modifié » (www) : « bizarre ».")
  })
  it("nomme les champs, selon la table si besoin", () => {
    expect(fieldName("records", "ip")).toBe("Adresse IP")
    expect(fieldName("block_rules", "kind")).toBe("Effet")
    expect(fieldName("zones", "nouveau_champ")).toBe("nouveau_champ")
    for (const f of ["rebindProtection", "rebindExceptions", "dot", "doh"]) expect(fieldName("settings", f)).not.toBe(f)
    for (const f of ["usage", "selector", "matchingType", "certificate", "algorithm", "fingerprintType", "fingerprint", "order", "naptrFlags", "service", "regexp", "replacement", "uri"])
      expect(fieldName("records", f)).not.toBe(f)
    expect(changeTitle({ table: "settings", label: "modules", op: "update", fields: [] })).toEqual({ kind: "Réglages", name: "Modules" })
  })
  it("range les champs, le nom d'abord", () => {
    const fields = ["inconnu", "dnssec_enabled", "kind", "name"].map((name) => ({ name }))
    expect(sortFields({ table: "zones", label: "a.lan", op: "create", fields }).map((f) => f.name)).toEqual(["name", "kind", "dnssec_enabled", "inconnu"])
  })
  it("affiche les valeurs", () => {
    expect(formatValue("vlans", "name", "")).toBe("vide")
    expect(formatValue("records", "ttl", null)).toBe("vide")
    expect(formatValue("settings", "cacheSize", null)).toBe("valeur par défaut")
    expect(formatValue("forwarders", "enabled", 0)).toBe("non")
    expect(formatValue("settings", "blocking", true)).toBe("oui")
    expect(formatValue("records", "priority", 0)).toBe("0")
    expect(formatValue("dhcp_scopes", "lease_time", 90000)).toBe("1 j 1 h")
    expect(formatValue("dhcp_scopes", "dns_servers", ["1.1.1.1", "9.9.9.9"])).toBe("1.1.1.1, 9.9.9.9")
    expect(formatValue("dhcp_scopes", "exclusions", [{ start: "10.0.0.1", end: "10.0.0.5" }])).toBe("10.0.0.1 – 10.0.0.5")
    expect(formatValue("dhcp_scopes", "options", [{ code: 66, type: "string", value: "tftp" }])).toBe("66 = tftp")
    expect(formatValue("dhcp_scopes", "classes", [{ name: "PXE", vendorClass: "PXEClient", arch: [7, 9], options: [] }])).toBe("PXE (vendorClass PXEClient; arch 7/9)")
    expect(formatValue("block_rules", "kind", "allow")).toBe("autorisé")
    expect(formatValue("block_policies", "schedule", { days: [1, 7], from: "08:00", to: "18:00" })).toBe("lun. dim. 08:00 – 18:00")
    const set = { services: ["tiktok"], safeSearch: { google: true, bing: false, youtube: "strict" } }
    expect(formatValue("settings", "global", set)).toBe("tiktok · Recherche sécurisée : google, youtube strict")
    expect(formatValue("settings", "rules", [{ ...set, targetKind: "vlan", target: "20", enabled: true }])).toBe(
      "VLAN 20 (tiktok · Recherche sécurisée : google, youtube strict)",
    )
  })
})
