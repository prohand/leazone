/** A page of a log: newest first, `nextCursor` when there is more. */
export type LogPage<T> = { items?: T[]; nextCursor?: number | null }

/** Rows of an export: more would weigh on the server and on the browser. */
export const exportMax = 50_000
/** Largest page the server gives. */
export const exportPage = 500

/** Reads the pages one after the other, up to `max` rows. `more`: some were left out. */
export async function readAll<T>(
  read: (before: number | undefined, limit: number) => Promise<LogPage<T>>,
  signal?: AbortSignal,
  progress?: (count: number) => void,
  max = exportMax,
): Promise<{ items: T[]; more: boolean }> {
  const items: T[] = []
  let before: number | undefined
  for (;;) {
    const page = await read(before, Math.min(exportPage, max - items.length))
    signal?.throwIfAborted()
    // A page may be empty and not the last one: a filter that the server applies after its reading.
    for (const e of page.items ?? []) items.push(e)
    progress?.(items.length)
    const next = page.nextCursor ?? undefined
    if (next === undefined || next === before) return { items, more: false }
    if (items.length >= max) return { items, more: true }
    before = next
  }
}
