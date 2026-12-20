import { describe, expect, it } from "vitest"
import { en } from "@/locales/en"
import { fill, t } from "./i18n"

const vars = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort()

describe("traductions", () => {
  it("remplit les variables", () => {
    expect(fill("{n} sur {total}", { n: 3, total: 10 })).toBe("3 sur 10")
    expect(fill("{absent}", {})).toBe("{absent}")
  })
  it("français par défaut", () => {
    expect(t("Annuler")).toBe("Annuler")
  })
  it("chaque texte anglais garde les variables du français", () => {
    for (const [fr, text] of Object.entries(en)) {
      expect(vars(text), fr).toEqual(vars(fr))
      expect(text.trim(), fr).not.toBe("")
    }
  })
})
