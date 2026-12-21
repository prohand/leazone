import { describe, expect, it } from "vitest"
import { safeNext } from "./safe-next"

describe("page demandée après la connexion", () => {
  it("garde une page de l'application", () => {
    expect(safeNext("/dhcp/leases?scope=a&q=b#x")).toBe("/dhcp/leases?scope=a&q=b#x")
    expect(safeNext("/logs?q=http://exemple.fr")).toBe("/logs?q=http://exemple.fr")
  })
  it("refuse un autre site", () => {
    for (const v of ["https://evil.com", "//evil.com", "/\\evil.com", "/\t/evil.com", "/\n/evil.com", "\t//evil.com", "javascript:alert(1)", "evil", "", null, undefined])
      expect(safeNext(v), String(v)).toBe("/")
  })
  it("refuse les pages de connexion", () => {
    for (const v of ["/login", "/login?next=/x", "/login/mfa", "/setup", "/a/../login", "/sso-done?sso=ok"]) expect(safeNext(v), v).toBe("/")
  })
})
