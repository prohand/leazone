// Same rules on the server for a login at the identity provider: safeNext in internal/api/h_sso.go.
const AUTH_PAGES = ["/login", "/login/mfa", "/setup-mfa", "/setup", "/sso-done"]

// Any host does: only used to see whether a path leaves it.
const BASE = "http://leazone.invalid"

/** Only allow internal, non-auth paths as redirect targets. */
export function safeNext(next: string | null | undefined): string {
  if (!next || !next.startsWith("/") || next.startsWith("//")) return "/"
  // URL parsers drop tabs and line breaks and read "\" as "/": "/<tab>/evil.com" would be another site.
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f\\]/.test(next)) return "/"
  try {
    const url = new URL(next, BASE)
    if (url.origin !== BASE || AUTH_PAGES.includes(url.pathname)) return "/"
  } catch {
    return "/"
  }
  return next
}
