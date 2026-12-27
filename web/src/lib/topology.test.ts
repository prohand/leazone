import { describe, expect, it } from "vitest"
import { clip, withoutPrefix, witnessState, witnessTarget } from "./topology"

describe("schéma du cluster", () => {
  it("textes courts", () => {
    expect(withoutPrefix("192.168.1.10/24")).toBe("192.168.1.10")
    expect(witnessTarget("https://192.168.1.4:7443/")).toBe("192.168.1.4:7443")
    expect(witnessTarget("ping:10.0.0.1,10.0.0.2")).toBe("10.0.0.1, 10.0.0.2")
    expect(clip("abcdef", 6)).toBe("abcdef")
    expect(clip("abcdefg", 6)).toBe("abcde…")
  })
})

describe("état du témoin", () => {
  const w = { mode: "container" as const, reachable: false }
  it("un secondaire en bonne santé ne contacte pas le témoin : ce n'est pas une panne", () => {
    expect(witnessState(w, "secondary")).toBe("unknown")
    expect(witnessState({ ...w, error: "délai dépassé" }, "secondary")).toBe("down")
    expect(witnessState({ ...w, lastOk: "2026-01-01T00:00:00Z" }, "secondary")).toBe("down")
  })
  it("le primaire le suit toujours", () => {
    expect(witnessState(w, "primary")).toBe("down")
    expect(witnessState({ ...w, reachable: true }, "primary")).toBe("ok")
  })
  it("sans témoin", () => {
    expect(witnessState(undefined, "primary")).toBe("unknown")
    expect(witnessState({ mode: "none" }, "primary")).toBe("unknown")
  })
})
