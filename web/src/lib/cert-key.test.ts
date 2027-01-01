import { describe, expect, it } from "vitest"
import { isOldCertKey } from "./cert-key"

describe("isOldCertKey", () => {
  it("tells the curves under 384 bits", () => {
    expect(["ECDSA P-224", "ECDSA P-256", "Ed25519"].map(isOldCertKey)).toEqual([true, true, true])
    expect(["ECDSA P-384", "ECDSA P-521", "RSA 2048", "RSA 3072", "", undefined].some(isOldCertKey)).toBe(false)
  })
})
