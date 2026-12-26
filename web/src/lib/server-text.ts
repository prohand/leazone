/*
 * Messages written by the server, always in French (errors of the API, states,
 * reasons): serverText() gives the English text in the English interface, from
 * locales/en/server, and changes nothing in French.
 *
 * What the server puts in a message (names, addresses, answers of other
 * servers) is never changed, and a message that is not known is shown as it is.
 */

import { serverTexts } from "@/lib/i18n"

type Kind = "" | "n" | "e" | "l"

/** A message with values: the texts around them, in order, and the kind of each value. */
type Pattern = { texts: string[]; ids: string[]; kinds: Kind[]; to: string }

/** Longer texts are not messages: not worth the search. */
const MAX_LENGTH = 5000
/** Most pieces that a message holding the separator itself is made of ("x (a, b, c)"). */
const MAX_PIECES = 12
/** Most messages inside one another. */
const MAX_DEPTH = 8

/** Days of a blocking rule: "lun,mar 21:00-07:00". Not in the table: "sam" alone may be a name. */
const DAYS: Record<string, string> = { lun: "Mon", mar: "Tue", mer: "Wed", jeu: "Thu", ven: "Fri", sam: "Sat", dim: "Sun" }
const SCHEDULE = /^([a-z]{3}(?:,[a-z]{3}){0,6}) (\d\d:\d\d-\d\d:\d\d)$/

/** Translator for a table of messages (see locales/en/server for the keys). */
export function makeServerText(messages: Record<string, string>) {
  const exact = new Map<string, string>()
  const patterns: Pattern[] = []
  for (const [fr, to] of Object.entries(messages)) {
    const parts = fr.split(/\{([nel]?)(\d+)\}/)
    if (parts.length === 1) {
      exact.set(fr, to)
      continue
    }
    const p: Pattern = { texts: [parts[0]], ids: [], kinds: [], to }
    for (let i = 1; i < parts.length; i += 3) {
      p.kinds.push(parts[i] as Kind)
      p.ids.push(parts[i] + parts[i + 1])
      p.texts.push(parts[i + 2])
    }
    patterns.push(p)
  }
  // The most precise first: "zone inconnue : {0}" before "zone {0}".
  const size = (p: Pattern) => p.texts.reduce((n, x) => n + x.length, 0)
  patterns.sort((a, b) => size(b) - size(a))

  /** The whole text as one message. */
  function whole(s: string): string | undefined {
    const same = exact.get(s)
    if (same !== undefined) return same
    for (const p of patterns) {
      const values = match(p, s)
      if (!values) continue
      const out = new Map(
        values.map((v, i) => [p.ids[i], p.kinds[i] === "e" ? text(v) : p.kinds[i] === "l" ? list(v) : v]),
      )
      return p.to.replace(/\{([nel]?\d+)\}/g, (m, id: string) => out.get(id) ?? m)
    }
    const plan = SCHEDULE.exec(s)
    if (plan) return `${plan[1].split(",").map((d) => DAYS[d] ?? d).join(",")} ${plan[2]}`
    return undefined
  }

  /** The text as one message, with or without the capital and the final period added to it. */
  function one(s: string): string | undefined {
    const lower = s.charAt(0).toLowerCase() + s.slice(1)
    const bare = (x: string) => {
      const found = whole(x)
      return found !== undefined || lower === s ? found : capital(whole(lower.slice(0, x.length)))
    }
    const found = bare(s)
    if (found !== undefined || !s.endsWith(".")) return found
    const x = bare(s.slice(0, -1))
    return x === undefined ? undefined : `${x}.`
  }

  /**
   * Messages joined by a separator, which a message may hold too: each one is
   * the shortest run of pieces that is known. all: every piece is known.
   */
  function pieces(s: string, sep: string): { text: string; all: boolean } | undefined {
    const parts = s.split(sep)
    let out = ""
    let all = true
    let before = false // the previous message is known
    let some = false
    for (let i = 0; i < parts.length; ) {
      let x: string | undefined
      let n = 0
      while (x === undefined && n < MAX_PIECES && i + n < parts.length) {
        x = one(parts.slice(i, i + ++n).join(sep))
        if (n === 1) x ??= afterColon(parts[i])
      }
      if (x === undefined) n = 1
      if (i > 0) out += before && x !== undefined ? sep.replace(" ;", ";") : sep
      out += x ?? parts[i]
      before = x !== undefined
      all &&= before
      some ||= before
      i += n
    }
    return some ? { text: out, all } : undefined
  }

  /** "9.9.9.9:53 : connexion refusée": a name, then a message. */
  function afterColon(s: string): string | undefined {
    const at = s.indexOf(" : ")
    const cause = at > 0 ? known(s.slice(at + 3)) : undefined
    return cause === undefined ? undefined : `${s.slice(0, at)}: ${cause}`
  }

  // Bounds for a text made to nest messages without end (answer of another server).
  const seen = new Map<string, string | undefined>()
  let depth = 0

  function known(s: string): string | undefined {
    if (seen.has(s)) return seen.get(s)
    if (depth >= MAX_DEPTH) return undefined
    depth++
    let found: string | undefined
    const sep = s.includes("\n") ? "\n" : " ; "
    if (s.includes(sep)) {
      const list = pieces(s, sep)
      found = list?.all ? list.text : (one(s) ?? list?.text)
    } else found = one(s) ?? afterColon(s)
    seen.set(s, found)
    if (--depth === 0) seen.clear()
    return found
  }

  const text = (s: string): string => (s.length <= MAX_LENGTH ? known(s) : undefined) ?? s

  /** Messages joined by commas. */
  const list = (s: string): string => (s.length <= MAX_LENGTH ? (exact.get(s) ?? pieces(s, ", ")?.text) : undefined) ?? s

  return { text, list }
}

const capital = (s: string | undefined) => s && s.charAt(0).toUpperCase() + s.slice(1)

/** Values of a message, undefined when s is not this message. No regular expression: always linear. */
function match(p: Pattern, s: string): string[] | undefined {
  const { texts, kinds } = p
  const last = texts.length - 1
  if (!s.startsWith(texts[0]) || !s.endsWith(texts[last])) return undefined
  let at = texts[0].length
  const end = s.length - texts[last].length
  if (at > end) return undefined
  const out: string[] = []
  for (let i = 1; i <= last; i++) {
    let next = end
    if (i < last) {
      // Before a final number, the last place is the right one: the value before it may hold the same text.
      const from = i === last - 1 && kinds[i] === "n" ? s.lastIndexOf(texts[i], end - texts[i].length) : s.indexOf(texts[i], at)
      if (from < at || from + texts[i].length > end) return undefined
      next = from
    }
    const value = s.slice(at, next)
    if (kinds[i - 1] === "n" && !/^\d+$/.test(value)) return undefined
    out.push(value)
    at = next + texts[i].length
  }
  return out
}

const messages = serverTexts && makeServerText(serverTexts.messages)
const names = serverTexts && makeServerText(serverTexts.names)

/** Message of the server in the language of the interface. */
export function serverText(s: string): string
export function serverText(s: string | undefined): string | undefined
export function serverText(s: string | undefined): string | undefined {
  return s && messages ? messages.text(s) : s
}

/** The same for messages joined by commas (reports of the import from Technitium). */
export function serverNotes(s: string): string {
  return messages ? messages.list(s) : s
}

/** Name that is written by the server or chosen by the user, who then keeps it as it is. */
export function serverName(s: string | undefined): string | undefined {
  return s && names ? names.text(s) : s
}
