import { describe, expect, it } from "vitest"
import { searchSettings, settingSections } from "./sections"

describe("recherche dans les réglages", () => {
  it("trouve par nom, mot-clé et rubrique, sans accents", () => {
    expect(searchSettings("cache ttl").map((h) => h.entry.target)).toEqual(["dns-cache-size"])
    expect(searchSettings("REDEMARRER")[0].section.id).toBe("general")
    expect(searchSettings("smtp")[0].section.id).toBe("notifications")
    expect(searchSettings("  ")).toEqual([])
    expect(searchSettings("zzz")).toEqual([])
  })
  it("chaque cible existe dans le code de la page", () => {
    const code = Object.values(import.meta.glob("./*.tsx", { query: "?raw", import: "default", eager: true })).join("\n")
    for (const s of settingSections) for (const e of s.entries) expect(code, e.target).toMatch(new RegExp(`(id|data-testid)="${e.target}"`))
  })
})
