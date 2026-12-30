// The strings of a TXT record (RecordData.strings of the API, internal/dnsconf/txt.go): as in a zone file,
// "a=1" "b=2". In the form there is one per line, without quotes when they are not needed.

/** A text as one quoted string. */
export function quoteTxt(text: string): string {
  const escaped = [...text].map((c) => {
    if (c === '"' || c === "\\") return "\\" + c
    const n = c.charCodeAt(0)
    return n < 0x20 || n === 0x7f ? "\\" + String(n).padStart(3, "0") : c
  })
  return `"${escaped.join("")}"`
}

/** The text of a quoted string, null when it holds bytes that are not text or are not visible. */
function unquoteTxt(quoted: string): string | null {
  const inner = quoted.slice(1, -1)
  if (/\\\d{3}/.test(inner.replace(/\\\\/g, ""))) return null
  return inner.replace(/\\(.)/gs, "$1")
}

/** API form -> lines of the form. */
export function txtLines(strings: string): string {
  return (strings.match(/"(?:[^"\\]|\\.)*"/gs) ?? [])
    .map((q) => {
      const text = unquoteTxt(q)
      return text && text === text.trim() && !text.startsWith('"') ? text : q
    })
    .join("\n")
}

/** Lines of the form -> API form. A line that starts with a quote is sent as typed. */
export function txtStrings(lines: string): string {
  return lines
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => (l.startsWith('"') ? l : quoteTxt(l)))
    .join(" ")
}

/** The whole text of the lines, as the server joins it. */
export function txtText(lines: string): string {
  const bytes: number[] = []
  const utf8 = new TextEncoder()
  for (const q of txtStrings(lines).match(/"(?:[^"\\]|\\.)*"/gs) ?? [])
    for (const m of q.slice(1, -1).matchAll(/\\(\d{3})|\\(.)|([^\\]+)/gs))
      if (m[1] && Number(m[1]) <= 255) bytes.push(Number(m[1]))
      else bytes.push(...utf8.encode(m[1] ?? m[2] ?? m[3]))
  return new TextDecoder("utf-8", { ignoreBOM: true }).decode(new Uint8Array(bytes))
}
