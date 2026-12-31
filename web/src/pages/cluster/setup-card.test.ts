import { describe, expect, it } from "vitest"
import { shownVip } from "./setup-card"

describe("IP virtuelle dans le formulaire", () => {
  const addresses = [{ prefix: "192.168.1.0/24" }]
  it("garde un préfixe que le serveur ne retrouverait pas seul", () => {
    expect(shownVip("192.168.1.10/32", addresses)).toBe("192.168.1.10/32")
    expect(shownVip("10.0.0.1/16", addresses)).toBe("10.0.0.1/16")
  })
  it("cache celui du réseau de l'interface", () => {
    expect(shownVip("192.168.1.10/24", addresses)).toBe("192.168.1.10")
    expect(shownVip("", addresses)).toBe("")
  })
})
