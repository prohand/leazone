/*
 * Test helper, never part of the build: the texts written in Go code, for
 * server.test.ts. A small lexer, not a parser: it only knows string literals,
 * brackets, `+`, and the calls and functions around them.
 */

type Token = { kind: "str" | "id" | "op" | "other"; text: string; line: number }

const TOKEN =
  /(\n)|[ \t\r]+|\/\/[^\n]*|\/\*[\s\S]*?\*\/|("(?:[^"\\\n]|\\.)*")|(`[^`]*`)|('(?:[^'\\\n]|\\.)+'|\d[\w.]*)|([\p{L}_][\p{L}\p{N}_]*)|(:=|==|!=|<=|>=|&&|\|\||\+=|\+\+|--|<-|\.\.\.|[^\s])/gu

/** Tokens of a Go file, comments removed, with the `;` that Go adds at the end of a line. */
function lex(code: string): Token[] {
  const out: Token[] = []
  let line = 1
  for (const m of code.matchAll(TOKEN)) {
    const [all, newline, quoted, raw, other, id, op] = m
    const last = out[out.length - 1]
    if (newline) {
      if (last && (last.kind !== "op" || /^([)\]}]|\+\+|--)$/.test(last.text))) out.push({ kind: "op", text: ";", line })
    } else if (quoted) out.push({ kind: "str", text: unquote(quoted), line })
    else if (raw) out.push({ kind: "str", text: raw.slice(1, -1), line })
    else if (other) out.push({ kind: "other", text: other, line })
    else if (id) out.push({ kind: "id", text: id, line })
    else if (op) out.push({ kind: "op", text: op, line })
    line += all.split("\n").length - 1
  }
  return out
}

/** Go string literal: the escapes of JSON, plus the ones of bytes (never in a message: a space). */
function unquote(s: string): string {
  return JSON.parse(s.replace(/\\(\\|x[0-9a-fA-F]{2}|[av]|U[0-9a-fA-F]{8}|[0-7]{3})/g, (m) => (m === "\\\\" ? m : " "))) as string
}

export type GoText = {
  file: string
  line: number
  /**
   * The text, the values put in it being {0}, {1}... in the order of the
   * arguments; {e0}, {e1}... for an error (%w, err.Error()).
   */
  text: string
  /** Function that holds it ("" outside of a function). */
  func: string
  /** What is just before the bracket that holds it: "fmt.Errorf", "n.log.Warn"... */
  call: string
}

const OPEN = "([{"
const CLOSE = ")]}"

/** Every text of a Go file: string literals, with what `+` adds to them. */
export function goTexts(file: string, code: string): GoText[] {
  const toks = lex(code)
  const out: GoText[] = []
  const stack: { call: string; start: number }[] = []
  let start = 0 // first token after the last `,` `;` or open bracket
  let func = ""
  for (let i = 0; i < toks.length; i++) {
    const { kind, text, line } = toks[i]
    if (kind === "op") {
      if (OPEN.includes(text)) {
        stack.push({ call: callBefore(toks, i), start })
        start = i + 1
      } else if (CLOSE.includes(text)) start = stack.pop()?.start ?? 0
      else if (text === "," || text === ";" || text === ":") start = i + 1
      continue
    }
    if (kind === "id" && text === "func" && stack.length === 0) {
      let j = i + 1
      if (toks[j]?.text === "(") while (toks[j++]?.text !== ")");
      func = toks[j]?.text ?? ""
    }
    if (kind !== "str") continue
    if (toks[i - 1]?.text === "+" && inText(toks, i - 1, start)) continue // read with the first literal
    const before = toks[i - 1]?.text === "+" ? operand(toks.slice(start, i - 1)) : undefined
    const parts: (string | Value)[] = before ? [before] : []
    let j = i
    while (j < toks.length) {
      if (toks[j].kind === "str") parts.push(toks[j++].text)
      else {
        const from = j
        j = operandEnd(toks, j)
        parts.push(operand(toks.slice(from, j)))
      }
      if (toks[j]?.text !== "+") break
      j++
    }
    out.push({ file, line, text: template(parts), func, call: stack[stack.length - 1]?.call ?? "" })
  }
  return out
}

type Value = { error: boolean }
const operand = (toks: Token[]): Value => ({ error: toks.some((t, i) => t.text === "Error" && toks[i + 1]?.text === "(") })

/** Whether a literal comes before the `+` at i in the same expression. */
function inText(toks: Token[], i: number, start: number): boolean {
  let depth = 0
  for (let j = i - 1; j >= start; j--) {
    if (toks[j].kind === "op" && CLOSE.includes(toks[j].text)) depth++
    else if (toks[j].kind === "op" && OPEN.includes(toks[j].text)) depth--
    else if (depth === 0 && toks[j].kind === "str" && /^[+]$/.test(toks[j + 1]?.text ?? "")) return true
  }
  return false
}

/** Dotted name just before the bracket at i. */
function callBefore(toks: Token[], i: number): string {
  let name = ""
  for (let j = i - 1; j >= 0 && (toks[j].kind === "id" || toks[j].text === "."); j--) {
    if (toks[j].kind === "id" && toks[j + 1]?.kind === "id") break
    name = toks[j].text + name
  }
  return name
}

/** Token after the operand at i. */
function operandEnd(toks: Token[], i: number): number {
  let depth = 0
  for (; i < toks.length; i++) {
    if (toks[i].kind !== "op") continue
    const x = toks[i].text
    if (OPEN.includes(x)) depth++
    else if (CLOSE.includes(x)) {
      if (depth-- === 0) break
    } else if (depth === 0 && x !== ".") break
  }
  return i
}

const VERB = /%(?:\[(\d+)\])?[-+# 0]*\d*(?:\.\d+)?([a-zA-Z%])/g

/** One text: every value becomes {n}, in order; %% is a percent sign. */
function template(parts: (string | Value)[]): string {
  let n = 0
  return parts
    .map((p) =>
      typeof p === "string"
        ? p.replace(VERB, (_, at: string | undefined, verb: string) => (verb === "%" ? "%" : `{${verb === "w" ? "e" : ""}${at ? Number(at) - 1 : n++}}`))
        : `{${p.error ? "e" : ""}${n++}}`,
    )
    .join("")
}
