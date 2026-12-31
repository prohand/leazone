import * as React from "react"
import { t } from "./i18n"

/*
 * Layout of the dashboard chosen by the user: order of the blocks and hidden
 * ones, kept in this browser (localStorage). Unknown or missing ids are fixed
 * on read, so a new block added by an update shows up at its default place.
 */

export const dashboardBlocks = [
  { id: "kpis", label: t("Chiffres clés") },
  { id: "chart", label: t("Requêtes DNS (dernière heure)") },
  { id: "dhcp", label: t("Étendues DHCP") },
  { id: "types", label: t("Types de requêtes (24 h)") },
  { id: "forwarders", label: t("Redirecteurs") },
  { id: "leases", label: t("Derniers baux") },
  { id: "cluster", label: t("Haute disponibilité") },
  { id: "blocked", label: t("Blocage") },
  { id: "tops", label: t("Classements (domaines, clients, bloqués)") },
] as const

export type BlockId = (typeof dashboardBlocks)[number]["id"]

// Blocks that were part of another one in an older version: hidden with it in a layout stored then.
const splitFrom: Partial<Record<BlockId, BlockId>> = { forwarders: "types", cluster: "dhcp", blocked: "dhcp" }

export type DashboardLayout = { order: BlockId[]; hidden: BlockId[] }

const KEY = "leazone.dashboard.layout"
const ids = dashboardBlocks.map((b) => b.id) as BlockId[]
export const defaultLayout: DashboardLayout = { order: ids, hidden: [] }

const isId = (v: unknown): v is BlockId => typeof v === "string" && (ids as string[]).includes(v)

/** Cleans a stored layout: drops unknown ids and duplicates, adds missing blocks where they are by default. */
export function normalizeLayout(raw: unknown): DashboardLayout {
  const r = (raw && typeof raw === "object" ? raw : {}) as { order?: unknown; hidden?: unknown }
  const order: BlockId[] = []
  for (const v of Array.isArray(r.order) ? r.order : []) if (isId(v) && !order.includes(v)) order.push(v)
  ids.forEach((id, i) => {
    if (order.includes(id)) return
    // Put a missing block after its default predecessor (or first).
    const prev = ids.slice(0, i).reverse().find((p) => order.includes(p))
    order.splice(prev ? order.indexOf(prev) + 1 : 0, 0, id)
  })
  const stored = (Array.isArray(r.hidden) ? r.hidden : []).filter(isId).filter((v, i, a) => a.indexOf(v) === i)
  const known: unknown[] = Array.isArray(r.order) ? r.order : ids
  const hidden = ids.filter((id) => {
    const from = splitFrom[id]
    return stored.includes(id) || (!!from && !known.includes(id) && stored.includes(from))
  })
  return { order, hidden }
}

/** Moves a block one step up (-1) or down (+1). */
export function moveBlock(l: DashboardLayout, id: BlockId, dir: -1 | 1): DashboardLayout {
  const i = l.order.indexOf(id)
  const j = i + dir
  if (i < 0 || j < 0 || j >= l.order.length) return l
  const order = [...l.order]
  ;[order[i], order[j]] = [order[j], order[i]]
  return { ...l, order }
}

export function toggleBlock(l: DashboardLayout, id: BlockId, visible: boolean): DashboardLayout {
  const hidden = l.hidden.filter((h) => h !== id)
  return { ...l, hidden: visible ? hidden : [...hidden, id] }
}

export const isDefaultLayout = (l: DashboardLayout) =>
  l.hidden.length === 0 && l.order.every((id, i) => id === defaultLayout.order[i])

function read(): DashboardLayout {
  try {
    return normalizeLayout(JSON.parse(localStorage.getItem(KEY) ?? "null"))
  } catch {
    return defaultLayout
  }
}

export function useDashboardLayout(): [DashboardLayout, (l: DashboardLayout) => void] {
  const [layout, setLayout] = React.useState(read)
  const save = React.useCallback((l: DashboardLayout) => {
    setLayout(l)
    try {
      if (isDefaultLayout(l)) localStorage.removeItem(KEY)
      else localStorage.setItem(KEY, JSON.stringify(l))
    } catch {
      // Private mode or full storage: the choice lasts until the page is closed.
    }
  }, [])
  return [layout, save]
}
