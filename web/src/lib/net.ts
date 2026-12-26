/* Small address helpers used for client-side form checks (the server validates again). */

export function isIPv4(v: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(v)
  return !!m && m.slice(1).every((o) => Number(o) <= 255 && String(Number(o)) === o)
}

/**
 * The 8 groups of an IPv6 address (numbers), or null when it is not one.
 * Accepts "::" once and an embedded IPv4 at the end (::ffff:192.0.2.1).
 */
function ipv6Groups(v: string): number[] | null {
  if (!v.includes(":") || !/^[0-9a-fA-F:.]+$/.test(v)) return null
  const halves = v.split("::")
  if (halves.length > 2) return null // ":::" or two "::"
  const parse = (s: string, last: boolean): number[] | null => {
    if (s === "") return []
    const out: number[] = []
    const parts = s.split(":")
    for (let i = 0; i < parts.length; i++) {
      const g = parts[i]
      if (last && i === parts.length - 1 && g.includes(".")) {
        if (!isIPv4(g)) return null
        const o = g.split(".").map(Number)
        out.push((o[0] << 8) | o[1], (o[2] << 8) | o[3])
      } else if (/^[0-9a-fA-F]{1,4}$/.test(g)) out.push(parseInt(g, 16))
      else return null // empty group: a single ":" at the start or end, or "::" split badly
    }
    return out
  }
  if (halves.length === 1) {
    const g = parse(v, true)
    return g && g.length === 8 ? g : null
  }
  const head = parse(halves[0], false)
  const tail = parse(halves[1], true)
  if (!head || !tail || head.length + tail.length > 7) return null
  return [...head, ...Array<number>(8 - head.length - tail.length).fill(0), ...tail]
}

/** Text that sorts IPv6 addresses in numerical order ("" when not one). */
export const ipv6Key = (v: string): string => (ipv6Groups(v) ?? []).map((g) => g.toString(16).padStart(4, "0")).join("")

export const isIPv6 = (v: string): boolean => ipv6Groups(v) !== null

export const isIP = (v: string) => isIPv4(v) || isIPv6(v)

/** Address of a server to reach: an IPv6 one may name its interface (fe80::1%eth0), as the server accepts. */
export const isServerIP = (v: string) => isIP(v) || isIPv6(/^([^%]+)%.+$/.exec(v)?.[1] ?? "")

export function isCidr(v: string): boolean {
  const i = v.lastIndexOf("/")
  if (i < 0) return false
  const ip = v.slice(0, i)
  const bits = v.slice(i + 1)
  if (!/^\d{1,3}$/.test(bits)) return false
  if (isIPv4(ip)) return Number(bits) <= 32
  if (isIPv6(ip)) return Number(bits) <= 128
  return false
}

/** A single address or a network, as the server's ParsePrefixOrAddr accepts. */
/** A network with more than 16 addresses: too many machines to trust them all. */
export function isWideNetwork(v: string): boolean {
  if (!isCidr(v)) return false
  const [ip, len] = v.split("/")
  return Number(len) < (isIPv4(ip) ? 28 : 124)
}

export const isIPOrCidr = (v: string) => isIP(v) || isCidr(v)

/** A domain name the server accepts (dnsconf.checkHostname), with or without the final dot. */
export function isDomainName(v: string): boolean {
  const name = v.replace(/\.$/, "")
  return name.length <= 253 && name.split(".").every((l) => l.length <= 63 && /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$/i.test(l))
}

/** Port typed in a form: 0 when empty (default port), null when it is not a port. */
export function parsePort(v: string): number | null {
  const s = v.trim()
  if (!s) return 0
  const n = Number(s)
  return /^\d+$/.test(s) && n >= 1 && n <= 65535 ? n : null
}

/** Split a textarea into trimmed non-empty lines. */
export const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)

/**
 * Reverse name for PTR lookups:
 * 192.168.1.10 -> 10.1.168.192.in-addr.arpa,
 * fd00::10 -> 0.1.0.0.(…).0.0.d.f.ip6.arpa (32 nibbles of the expanded address).
 */
export function reverseName(ip: string): string | null {
  if (isIPv4(ip)) return ip.split(".").reverse().join(".") + ".in-addr.arpa"
  const groups = ipv6Groups(ip)
  if (!groups) return null
  const nibbles = groups.map((g) => g.toString(16).padStart(4, "0")).join("")
  return nibbles.split("").reverse().join(".") + ".ip6.arpa"
}

/**
 * Reverse zone the server creates for a network typed as a zone name (port of
 * dnsconf.ReverseZone): /8, /16, /24 or an IPv6 multiple of 4. Null otherwise.
 */
export function reverseZoneOf(cidr: string): string | null {
  if (!isCidr(cidr)) return null
  const [ip, len] = cidr.split("/")
  const [size, step, max] = isIPv4(ip) ? [32, 8, 24] : [128, 4, 124]
  const bits = Number(len)
  if (!bits || bits % step || bits > max) return null
  return reverseName(ip)?.split(".").slice((size - bits) / step).join(".") ?? null
}

/** Host of a URL, without IPv6 brackets; null when it does not parse. */
export function urlHost(url: string): string | null {
  try {
    // The browser refuses an IPv6 address with its interface: https://[fe80::1%25eth0]/
    const zone = /^(\w+:\/\/\[[^\]%/]+)%25([^\]/]+)(\].*)$/.exec(url)
    if (zone) return `${new URL(zone[1] + zone[3]).hostname.slice(1, -1)}%${decodeURIComponent(zone[2])}`
    return new URL(url).hostname.replace(/^\[|\]$/g, "")
  } catch {
    return null
  }
}

/** IP of a DoH address whose host is an IP: it is then the address of the server. Null for a name. */
export function dohIP(url: string): string | null {
  const host = urlHost(url.trim())
  return host && isServerIP(host) ? host : null
}

/** "192.168.1.4:7443", "[fd00::5]:7443" */
export const hostPort = (host: string, port: number | string) => (host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`)
