import { describe, expect, it } from "vitest"
import { csvCell, localDay } from "./csv"

describe("dates des fichiers", () => {
  it("jour en heure locale, même près de minuit", () => {
    expect(localDay(new Date(2026, 0, 5, 0, 1))).toBe("2026-01-05")
    expect(localDay(new Date(2026, 11, 31, 23, 59))).toBe("2026-12-31")
  })
})

describe("cellules CSV", () => {
  it("valeurs ordinaires inchangées", () => {
    expect(csvCell("nas-01")).toBe("nas-01")
    expect(csvCell("aa:bb:cc:00:00:01")).toBe("aa:bb:cc:00:00:01")
    expect(csvCell("eth0/1-2 (salon)")).toBe("eth0/1-2 (salon)")
    expect(csvCell(-12.5)).toBe("-12,5")
    expect(csvCell(null)).toBe("")
    expect(csvCell("salon, bureau")).toBe('"salon, bureau"')
    expect(csvCell('dit "test"')).toBe('"dit ""test"""')
  })
  it("mêmes guillemets que ceux retirés par l'import des réservations", () => {
    // Shared with TestUnquoteCSV (internal/dhcpconf).
    const files = import.meta.glob("../../../internal/dhcpconf/testdata/csv-quotes.json", { query: "?raw", import: "default", eager: true })
    const cases = JSON.parse(Object.values(files)[0] as string) as { text: string; cell: string }[]
    expect(cases.length).toBeGreaterThan(5)
    for (const { text, cell } of cases) {
      const quoted = csvCell(text)
      expect(quoted.startsWith('"') ? quoted.slice(1, -1).replace(/""/g, '"') : quoted, text).toBe(cell)
    }
  })
  it("aucune formule, au début ou après un séparateur", () => {
    expect(csvCell("=1+1")).toBe("'=1+1")
    expect(csvCell("@x")).toBe("'@x")
    expect(csvCell("\t=1")).toMatch(/^"'\t/)
    for (const sep of [",", ";", "\t", "\r", "\n"]) {
      for (const lead of ["", " ", '"']) {
        const cell = csvCell(`x${sep}${lead}=1+1`)
        expect(cell.startsWith('"') && cell.endsWith('"')).toBe(true)
        expect(cell.slice(1)).not.toMatch(/[,;\t\r\n][\s"]*[=+\-@]/)
      }
    }
  })
})
