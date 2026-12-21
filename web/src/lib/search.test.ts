import { describe, expect, it } from "vitest"
import { matchesSearch, paletteFilter } from "./search"

describe("recherche", () => {
  it("palette : noms avec points et adresses", () => {
    expect(paletteFilter("Zone maison.lan", "maison.lan")).toBe(1)
    expect(paletteFilter("Zone maison.lan", "lan")).toBe(1)
    expect(paletteFilter("Étendue IOT", "192.168.20", ["dhcp", "192.168.20.0/24"])).toBe(0.5)
    expect(paletteFilter("Étendue IOT", "192.168.30", ["dhcp", "192.168.20.0/24"])).toBe(0)
    expect(paletteFilter("Journal d'audit", "d'audit")).toBe(1)
  })
  it("palette : début de mot, sans accents", () => {
    expect(paletteFilter("Étendues", "eten")).toBe(1)
    expect(paletteFilter("Étendues", "dues")).toBe(0)
    expect(paletteFilter("Étendues", "")).toBe(1)
    expect(paletteFilter("Étendues", "...")).toBe(0)
  })
  it("tableaux : une des colonnes contient le texte", () => {
    expect(matchesSearch(["Libéré", null], " libere ")).toBe(true)
    expect(matchesSearch(["a", "b"], "a b")).toBe(false)
    expect(matchesSearch([undefined, 42], "4")).toBe(true)
    expect(matchesSearch([null], "  ")).toBe(true)
  })
})
