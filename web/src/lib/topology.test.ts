import { describe, expect, it } from "vitest"
import { clip, withoutPrefix, witnessTarget } from "./topology"

describe("schéma du cluster", () => {
  it("textes courts", () => {
    expect(withoutPrefix("192.168.1.10/24")).toBe("192.168.1.10")
    expect(witnessTarget("https://192.168.1.4:7443/")).toBe("192.168.1.4:7443")
    expect(witnessTarget("ping:10.0.0.1,10.0.0.2")).toBe("10.0.0.1, 10.0.0.2")
    expect(clip("abcdef", 6)).toBe("abcdef")
    expect(clip("abcdefg", 6)).toBe("abcde…")
  })
})
