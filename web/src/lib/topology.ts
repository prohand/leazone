/* Short texts of the cluster drawing (its boxes have a fixed size). */

/** Cuts a text to `max` characters, "…" included. */
export const clip = (s: string, max: number) => (s.length > max ? `${s.slice(0, max - 1)}…` : s)

/** "192.168.1.10/24" -> "192.168.1.10" */
export const withoutPrefix = (addr: string) => addr.replace(/\/\d+$/, "")

/** Witness address without its scheme: "https://192.168.1.4:7443/" -> "192.168.1.4:7443", "ping:10.0.0.1,10.0.0.2" -> "10.0.0.1, 10.0.0.2". */
export const witnessTarget = (addr: string) =>
  addr
    .replace(/^(https?:\/\/|ping:)/i, "")
    .replace(/\/+$/, "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .join(", ")
