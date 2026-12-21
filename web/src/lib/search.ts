/* Text search shared by the tables, the CSV exports and the command palette. */

/** Case and accent insensitive form of a text. */
export const normalizeText = (s: string) => s.normalize("NFD").replace(/\p{Diacritic}/gu, "").toLowerCase()

/** True when one of the values contains the search (an empty search matches everything). */
export function matchesSearch(values: unknown[], search: string): boolean {
  const q = normalizeText(search.trim())
  if (!q) return true
  return values.some((v) => v !== null && v !== undefined && normalizeText(String(v)).includes(q))
}

// Names and addresses are split like the text typed: "maison.lan" is two words on both sides.
const words = (s: string) => normalizeText(s).split(/[\s'’./:-]+/).filter(Boolean)

/**
 * Predictable matching of the palette: every typed word must start a word of
 * the item. Title matches rank above keyword matches.
 */
export function paletteFilter(value: string, search: string, keywords?: string[]): number {
  const terms = words(search)
  if (terms.length === 0) return search.trim() ? 0 : 1
  const title = words(value)
  const all = title.concat(words((keywords ?? []).join(" ")))
  if (!terms.every((t) => all.some((w) => w.startsWith(t)))) return 0
  return terms.every((t) => title.some((w) => w.startsWith(t))) ? 1 : 0.5
}
