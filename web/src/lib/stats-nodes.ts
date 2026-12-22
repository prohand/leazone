import type { ClusterView } from "@/api/types"

export type NodeOption = { value: string; name: string; self: boolean }

/** Nodes offered by the statistics page: "self" for this one, else the node id. None without a cluster. */
export function statsNodes(view?: ClusterView): NodeOption[] {
  if (!view?.enabled) return []
  return (view.nodes ?? [])
    .filter((n) => n.self || n.id)
    .map((n) => ({ value: n.self ? "self" : n.id!, name: n.name || n.addr || n.id || "", self: !!n.self }))
}

/** Node to ask for: the one of the URL, "all" when it is not in the cluster (any more). */
export function statsNode(asked: string, view?: ClusterView): string {
  if (!view?.enabled || asked === "all") return asked
  if (view.nodes?.some((n) => n.self && n.id === asked)) return "self"
  return statsNodes(view).some((o) => o.value === asked) ? asked : "all"
}
