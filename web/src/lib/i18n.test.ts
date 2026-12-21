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
  it("chaque texte passé à t() est traduit", () => {
    const files = import.meta.glob("../**/*.{ts,tsx}", { query: "?raw", import: "default", eager: true }) as Record<string, string>
    const missing: string[] = []
    for (const [file, code] of Object.entries(files)) {
      if (file.includes(".test.")) continue
      for (const m of code.matchAll(/(?<![\w.])t\(\s*"((?:[^"\\]|\\.)*)"/g)) {
        const key = JSON.parse(`"${m[1]}"`) as string
        if (!(key in en)) missing.push(`${file} : ${key}`)
      }
    }
    expect(missing).toEqual([])
  })
  it("chaque action du journal d'audit est traduite", () => {
    // Given to t() from a table: not seen by the test above.
    const files = import.meta.glob("../pages/logs/audit-tab.tsx", { query: "?raw", import: "default", eager: true }) as Record<string, string>
    const table = /actionLabel: Record<string, string> = \{([\s\S]*?)\n\}/.exec(Object.values(files)[0])?.[1] ?? ""
    const labels = [...table.matchAll(/: "((?:[^"\\]|\\.)*)"/g)].map((m) => JSON.parse(`"${m[1]}"`) as string)
    expect(labels.length).toBeGreaterThan(100)
    expect(labels.filter((l) => !(l in en))).toEqual([])
  })
  it("aucun texte traduit deux fois différemment", () => {
    const files = import.meta.glob("../locales/en/*.ts", { eager: true }) as Record<string, Record<string, Record<string, string>>>
    const seen = new Map<string, string>()
    for (const [file, mod] of Object.entries(files)) {
      if (file.endsWith("/index.ts")) continue
      for (const [fr, text] of Object.values(mod).flatMap((m) => Object.entries(m))) {
        if (seen.has(fr)) expect(text, `${file} : ${fr}`).toBe(seen.get(fr))
        seen.set(fr, text)
      }
    }
  })
  it("chaque texte anglais garde les variables du français", () => {
    for (const [fr, text] of Object.entries(en)) {
      expect(vars(text), fr).toEqual(vars(fr))
      expect(text.trim(), fr).not.toBe("")
    }
  })
})
