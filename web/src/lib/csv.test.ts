import { describe, expect, it } from "vitest"
import { localDay } from "./csv"

describe("dates des fichiers", () => {
  it("jour en heure locale, même près de minuit", () => {
    expect(localDay(new Date(2026, 0, 5, 0, 1))).toBe("2026-01-05")
    expect(localDay(new Date(2026, 11, 31, 23, 59))).toBe("2026-12-31")
  })
})
