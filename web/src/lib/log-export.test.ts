import { describe, expect, it } from "vitest"
import { readAll } from "./log-export"

/** A log of n entries, ids n..1, that skips odd pages when asked. */
const log = (n: number, size: number) => async (before: number | undefined, limit: number) => {
  const items: number[] = []
  for (let i = (before ?? n + 1) - 1; i > 0 && items.length < Math.min(size, limit); i--) items.push(i)
  const last = items[items.length - 1]
  return { items, nextCursor: last && last > 1 ? last : null }
}

describe("log export", () => {
  it("reads every page once, newest first", async () => {
    const seen: number[] = []
    const r = await readAll(log(25, 10), undefined, (c) => seen.push(c))
    expect(r.items).toEqual(Array.from({ length: 25 }, (_, i) => 25 - i))
    expect(r.more).toBe(false)
    expect(seen).toEqual([10, 20, 25])
  })
  it("stops at the maximum and says so", async () => {
    const r = await readAll(log(25, 10), undefined, undefined, 12)
    expect(r.items).toHaveLength(12)
    expect(r.more).toBe(true)
    expect((await readAll(log(12, 10), undefined, undefined, 12)).more).toBe(false)
  })
  it("goes on after an empty page", async () => {
    const pages = [{ items: [], nextCursor: 5 }, { items: [4], nextCursor: null }]
    expect((await readAll<number>(async () => pages.shift()!)).items).toEqual([4])
  })
  it("stops when it is asked to", async () => {
    const ctl = new AbortController()
    const p = readAll(log(1000, 1), ctl.signal, (c) => c === 3 && ctl.abort())
    await expect(p).rejects.toThrow()
  })
})
