import { describe, expect, it } from "vitest"
import { delegatedIn, localZoneOf, relativeName } from "./dns"

describe("redirecteur conditionnel dans une zone locale", () => {
  const zones = [{ name: "maison.lan" }, { name: "dev.maison.lan" }, { name: "autre.lan" }]
  it("la zone la plus précise répond", () => {
    expect(localZoneOf("AD.maison.lan.", zones)?.name).toBe("maison.lan")
    expect(localZoneOf("x.dev.maison.lan", zones)?.name).toBe("dev.maison.lan")
    expect(localZoneOf("maison.lan", zones)?.name).toBe("maison.lan")
    expect(localZoneOf("supermaison.lan", zones)).toBeUndefined()
    expect(localZoneOf("lan", zones)).toBeUndefined()
    expect(localZoneOf("", zones)).toBeUndefined()
  })
  it("un NS sur le domaine, ou au-dessus, le délègue", () => {
    expect(delegatedIn("ad.maison.lan", "maison.lan", ["maison.lan."])).toBe(false)
    expect(delegatedIn("ad.maison.lan", "maison.lan", ["maison.lan.", "ad.maison.lan."])).toBe(true)
    expect(delegatedIn("x.ad.maison.lan", "maison.lan", ["AD.maison.lan."])).toBe(true)
    expect(delegatedIn("ad.maison.lan", "maison.lan", ["x.ad.maison.lan.", "bad.maison.lan."])).toBe(false)
    expect(delegatedIn("maison.lan", "maison.lan", ["maison.lan.", "ad.maison.lan."])).toBe(false)
  })
  it("nom relatif à la zone", () => {
    expect(relativeName("x.ad.maison.lan.", "maison.lan")).toBe("x.ad")
    expect(relativeName("maison.lan", "maison.lan.")).toBe("@")
  })
})
