import { describe, expect, it } from "vitest"
import { cleanDomain, daysLabel, scheduleLabel } from "./blocking"

describe("horaires de blocage", () => {
  it("jours", () => {
    expect(daysLabel([1, 2, 3, 4, 5, 6, 7])).toBe("Tous les jours")
    expect(daysLabel([5, 1, 2, 3, 4])).toBe("Lun → ven")
    expect(daysLabel([6, 7])).toBe("Sam, dim")
    expect(daysLabel([1, 3, 5, 3])).toBe("Lun, mer, ven")
  })
  it("libellé complet", () => {
    expect(scheduleLabel(null)).toBe("Toujours")
    expect(scheduleLabel({ days: [1, 2, 3, 4, 5, 6, 7], from: "21:00", to: "07:00" })).toBe("Tous les jours · 21:00 → 07:00 (lendemain)")
    expect(scheduleLabel({ days: [6, 7], from: "08:00", to: "12:00" })).toBe("Sam, dim · 08:00 → 12:00")
  })
  it("nom de domaine saisi", () => {
    expect(cleanDomain("https://Ads.Example.com/page")).toBe("ads.example.com")
    expect(cleanDomain("pas un domaine !")).toBeNull()
  })
})
