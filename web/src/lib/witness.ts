import { hostPort, isIP } from "./net"

/*
 * Witness of a cluster: the server stores "", "ping:IP,IP" or "https://host:port";
 * the form shows a kind and an address.
 */

export type WitnessKind = "container" | "ping" | "none"

/** Port of the witness container, left out of the form (config.DefaultClusterPort). */
const DEFAULT_PORT = "7443"

/** Stored value -> form. */
export function witnessOf(w: string): { kind: WitnessKind; ip: string } {
  if (w.startsWith("ping:")) return { kind: "ping", ip: w.slice(5).split(",").join(", ") }
  if (!w.startsWith("https://")) return { kind: "none", ip: "" }
  // Not URL(): it drops the port 443.
  const m = /^https:\/\/(?:\[([^\]]+)\]|([^:/]+))(?::(\d+))?\/?$/.exec(w)
  if (!m) return { kind: "container", ip: "" }
  const host = m[1] ?? m[2]
  const port = m[3] ?? DEFAULT_PORT
  // A name alone is refused by the server: its port stays.
  return { kind: "container", ip: port === DEFAULT_PORT && isIP(host) ? host : hostPort(host, port) }
}

/** Form -> value for the server: an IP alone, or with a port ("192.168.1.4:8443", "[fd00::5]:8443"). */
export function witnessValue(kind: WitnessKind, typed: string): string {
  const v = typed.trim()
  if (kind === "none") return ""
  if (kind === "ping") return `ping:${v.split(/[\s,;]+/).filter(Boolean).join(",")}`
  const bare = v.replace(/^\[([^\]]*)\]$/, "$1")
  if (isIP(bare)) return bare
  return v.includes(":") && !v.startsWith("https://") ? `https://${v}` : v
}
