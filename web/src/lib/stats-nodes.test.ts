import { describe, expect, it } from "vitest"
import type { ClusterView } from "@/api/types"
import { statsNode, statsNodes } from "./stats-nodes"

const view: ClusterView = {
  enabled: true,
  nodes: [
    { id: "a1", name: "ns1", self: true },
    { id: "b2", name: "ns2" },
    { id: "", addr: "10.0.0.3:7443" },
  ],
}

describe("nœuds de la page Statistiques", () => {
  it("liste tous les nœuds connus du cluster", () => {
    expect(statsNodes(view)).toEqual([
      { value: "self", name: "ns1", self: true },
      { value: "b2", name: "ns2", self: false },
    ])
  })
  it("rien sans cluster", () => {
    expect(statsNodes(undefined)).toEqual([])
    expect(statsNodes({ enabled: false, nodes: view.nodes })).toEqual([])
  })
  it("nœud demandé : gardé, ramené à « self », ou tout le cluster s'il est inconnu", () => {
    expect(statsNode("b2", view)).toBe("b2")
    expect(statsNode("self", view)).toBe("self")
    expect(statsNode("a1", view)).toBe("self")
    expect(statsNode("parti", view)).toBe("all")
    expect(statsNode("all", view)).toBe("all")
    expect(statsNode("b2", undefined)).toBe("b2")
  })
})
