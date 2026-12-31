import { describe, expect, it } from "vitest"
import type { Stats } from "@/api/types"
import { dayTrend, typeParts } from "./trends"

describe("tendance sur 24 h", () => {
  const stats = (since: string | null) =>
    ({ dns: { queries: 200 }, previous: { from: "2026-01-01T10:00:00Z", to: "2026-01-02T10:00:00Z", since, dns: { queries: 100 } } }) as Stats

  it("compare deux jours entiers", () => {
    expect(dayTrend(stats("2026-01-01T10:00:00Z"))).toMatchObject({ now: { queries: 200 }, before: { queries: 100 } })
  })
  it("ne compare pas avec un jour incomplet ou absent", () => {
    expect(dayTrend(stats("2026-01-02T07:00:00Z"))).toBeNull()
    expect(dayTrend(stats(null))).toBeNull()
    expect(dayTrend(undefined)).toBeNull()
  })
})

describe("couleur des types de requêtes", () => {
  it("un type garde sa couleur quand son rang change", () => {
    const a = typeParts([{ name: "A", count: 9 }, { name: "AAAA", count: 5 }])
    const b = typeParts([{ name: "AAAA", count: 9 }, { name: "A", count: 5 }])
    expect(a.find((x) => x.name === "A")?.color).toBe(b.find((x) => x.name === "A")?.color)
  })
  it("jamais deux fois la même couleur dans les premiers, gris ensuite", () => {
    const l = typeParts(["MX", "A", "TXT", "HTTPS", "SRV", "PTR"].map((name, i) => ({ name, count: 10 - i })))
    expect(new Set(l.slice(0, 4).map((x) => x.color)).size).toBe(4)
    expect(l.slice(0, 4).every((x) => x.color !== 6)).toBe(true)
    expect(l.slice(4).map((x) => x.color)).toEqual([6, 6])
  })
})
