import type { ForwarderConfig, ForwarderProtocol, InterfaceType, RecordType } from "@/api/types"
import { LOCALE } from "./format"
import { t } from "./i18n"

/** "86400" -> "1 jour", "5400" -> "1 h 30 min". */
export function humanDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return ""
  if (seconds === 0) return "0 s"
  const units: [number, string, string][] = [
    [604800, t("semaine"), t("semaines")],
    [86400, t("jour"), t("jours")],
    [3600, "h", "h"],
    [60, "min", "min"],
    [1, "s", "s"],
  ]
  const parts: string[] = []
  let rest = Math.floor(seconds)
  for (const [size, one, many] of units) {
    const n = Math.floor(rest / size)
    if (n > 0) {
      parts.push(`${n} ${n > 1 ? many : one}`)
      rest -= n * size
    }
    if (parts.length === 2) break
  }
  return parts.join(" ")
}

export const recordTypes: RecordType[] = ["A", "AAAA", "CNAME", "MX", "TXT", "SRV", "PTR", "NS", "CAA", "HTTPS", "SVCB"]

export const recordTypeHelp: Record<RecordType, string> = {
  A: "Adresse IPv4 d'un nom.",
  AAAA: "Adresse IPv6 d'un nom.",
  CNAME: "Alias vers un autre nom.",
  MX: "Serveur de messagerie du domaine.",
  TXT: "Texte libre (SPF, vérification de domaine…).",
  SRV: "Emplacement d'un service (port et serveur).",
  PTR: "Nom associé à une adresse IP (zone inverse).",
  NS: "Serveur DNS faisant autorité pour un nom.",
  CAA: "Autorités de certification qui peuvent créer un certificat pour ce nom.",
  HTTPS: "Comment joindre un site web (protocoles, port, adresses) en une seule requête.",
  SVCB: "Comme HTTPS, pour un autre service (ex. : DNS chiffré).",
}

/** Tags of a CAA record, with a short French explanation. */
export const caaTags = [
  { value: "issue", label: "issue : peut créer des certificats" },
  { value: "issuewild", label: "issuewild : peut créer des certificats « joker » (*.)" },
  { value: "iodef", label: "iodef : où signaler une demande refusée" },
] as const

/** Parameters of SVCB / HTTPS records accepted by the server. */
export const svcParamKeys = ["mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint", "dohpath"]

export const lookupTypes = ["A", "AAAA", "CNAME", "MX", "TXT", "SRV", "PTR", "NS", "SOA", "CAA", "HTTPS", "SVCB"] as const

export const interfaceTypeLabel: Record<InterfaceType, string> = {
  physical: "Physique",
  vlan: "VLAN",
  bond: "Agrégat",
  bridge: "Pont",
  loopback: "Boucle locale",
  virtual: "Virtuelle",
  other: "Autre",
}

export const protocolLabel: Record<ForwarderProtocol, string> = {
  udp: "UDP",
  tcp: "TCP",
  dot: "DoT",
  doh: "DoH",
}

export const protocolLongLabel: Record<ForwarderProtocol, string> = {
  udp: "UDP (classique)",
  tcp: "TCP",
  dot: "DoT : DNS chiffré par TLS",
  doh: "DoH : DNS chiffré par HTTPS",
}

export const defaultPort: Record<ForwarderProtocol, number> = { udp: 53, tcp: 53, dot: 853, doh: 443 }

/** Address of a forwarder: "9.9.9.9:853", "[2620:fe::fe]:53" or its DoH URL. */
export function forwarderTarget(f: ForwarderConfig): string {
  if (f.protocol === "doh") return f.dohUrl ?? ""
  const port = f.port ?? defaultPort[f.protocol ?? "udp"]
  const addr = f.address?.includes(":") ? `[${f.address}]` : (f.address ?? "")
  return `${addr}:${port}`
}

export function formatLatency(ms: number | undefined | null): string {
  if (ms === undefined || ms === null || !Number.isFinite(ms)) return ""
  return ms < 10 ? `${ms.toLocaleString(LOCALE, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} ms` : `${Math.round(ms)} ms`
}

export function hitRate(hits = 0, misses = 0): number | null {
  const total = hits + misses
  return total > 0 ? hits / total : null
}

export const percent = (v: number) => `${Math.round(v * 100)} %`
