import type { ForwarderConfig, ForwarderProtocol, InterfaceType, RecordData, RecordType } from "@/api/types"
import { LOCALE, PCT } from "./format"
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

export const recordTypes: RecordType[] = ["A", "AAAA", "CNAME", "MX", "TXT", "SRV", "PTR", "NS", "CAA", "HTTPS", "SVCB", "TLSA", "SSHFP", "NAPTR", "URI", "DNAME"]

export const recordTypeHelp: Record<RecordType, string> = {
  A: t("Adresse IPv4 d'un nom."),
  AAAA: t("Adresse IPv6 d'un nom."),
  CNAME: t("Alias vers un autre nom."),
  MX: t("Serveur de messagerie du domaine."),
  TXT: t("Texte libre (SPF, vérification de domaine…)."),
  SRV: t("Emplacement d'un service (port et serveur)."),
  PTR: t("Nom associé à une adresse IP (zone inverse)."),
  NS: t("Serveur DNS faisant autorité pour un nom."),
  CAA: t("Autorités de certification qui peuvent créer un certificat pour ce nom."),
  HTTPS: t("Comment joindre un site web (protocoles, port, adresses) en une seule requête."),
  SVCB: t("Comme HTTPS, pour un autre service (ex. : DNS chiffré)."),
  TLSA: t("Certificat attendu sur un service (DANE), vérifié grâce à DNSSEC."),
  SSHFP: t("Empreinte de la clé d'un serveur SSH."),
  NAPTR: t("Règle de réécriture vers un service (téléphonie SIP, ENUM)."),
  URI: t("Adresse web complète d'un service."),
  DNAME: t("Redirige tous les noms en dessous de celui-ci vers un autre domaine. Le nom lui-même n'est pas redirigé."),
}

/** Tags of a CAA record, with a short French explanation. */
export const caaTags = [
  { value: "issue", label: t("issue : peut créer des certificats") },
  { value: "issuewild", label: t("issuewild : peut créer des certificats « joker » (*.)") },
  { value: "iodef", label: t("iodef : où signaler une demande refusée") },
] as const

/** Parameters of SVCB / HTTPS records accepted by the server. */
export const svcParamKeys = ["mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint", "dohpath"]

/** Choices of the numbered fields of TLSA and SSHFP records. */
export const numberedChoices: Partial<Record<keyof RecordData, { value: string; label: string }[]>> = {
  usage: [
    { value: "3", label: t("3 : ce certificat (DANE-EE)") },
    { value: "2", label: t("2 : cette autorité (DANE-TA)") },
    { value: "1", label: t("1 : ce certificat, et une autorité reconnue") },
    { value: "0", label: t("0 : cette autorité, et une autorité reconnue") },
  ],
  selector: [
    { value: "1", label: t("1 : la clé publique") },
    { value: "0", label: t("0 : le certificat entier") },
  ],
  matchingType: [
    { value: "1", label: "1 : SHA-256" },
    { value: "2", label: "2 : SHA-512" },
    { value: "0", label: t("0 : le contenu entier") },
  ],
  algorithm: [
    { value: "4", label: "4 : Ed25519" },
    { value: "3", label: "3 : ECDSA" },
    { value: "1", label: "1 : RSA" },
    { value: "6", label: "6 : Ed448" },
    { value: "2", label: "2 : DSA" },
  ],
  fingerprintType: [
    { value: "2", label: "2 : SHA-256" },
    { value: "1", label: "1 : SHA-1" },
  ],
}

export const lookupTypes = ["A", "AAAA", "CNAME", "MX", "TXT", "SRV", "PTR", "NS", "SOA", "CAA", "HTTPS", "SVCB", "TLSA", "SSHFP", "NAPTR", "URI", "DNAME"] as const

export const interfaceTypeLabel: Record<InterfaceType, string> = {
  physical: t("Physique"),
  vlan: "VLAN",
  bond: t("Agrégat"),
  bridge: t("Pont"),
  loopback: t("Boucle locale"),
  virtual: t("Virtuelle"),
  other: t("Autre"),
}

export const protocolLabel: Record<ForwarderProtocol, string> = {
  udp: "UDP",
  tcp: "TCP",
  dot: "DoT",
  doh: "DoH",
}

export const protocolLongLabel: Record<ForwarderProtocol, string> = {
  udp: t("UDP (classique)"),
  tcp: "TCP",
  dot: t("DoT : DNS chiffré par TLS"),
  doh: t("DoH : DNS chiffré par HTTPS"),
}

export const defaultPort: Record<ForwarderProtocol, number> = { udp: 53, tcp: 53, dot: 853, doh: 443 }

/** Address of a forwarder: "9.9.9.9:853", "[2620:fe::fe]:53" or its DoH URL. */
export function forwarderTarget(f: ForwarderConfig): string {
  if (f.protocol === "doh") return f.dohUrl ?? ""
  const port = f.port ?? defaultPort[f.protocol ?? "udp"]
  const addr = f.address?.includes(":") ? `[${f.address}]` : (f.address ?? "")
  return `${addr}:${port}`
}

const bareName = (v: string) => v.trim().toLowerCase().replace(/\.$/, "")

/** Reports whether `name` is `domain` or below it. */
export function inDomain(name: string, domain: string): boolean {
  const n = bareName(name)
  const d = bareName(domain)
  return d !== "" && (n === d || n.endsWith("." + d))
}

/** The local zone that answers for a domain: the longest one that contains it. */
export function localZoneOf<Z extends { name?: string }>(domain: string, zones: Z[]): Z | undefined {
  return zones
    .filter((z) => inDomain(domain, z.name ?? ""))
    .sort((a, b) => bareName(b.name ?? "").length - bareName(a.name ?? "").length)[0]
}

/**
 * Reports whether a local zone gives a domain away: a NS record on the domain,
 * or above it, below the top of the zone. `names` are the owners of its NS records.
 */
export function delegatedIn(domain: string, zone: string, names: string[]): boolean {
  return names.some((n) => bareName(n) !== bareName(zone) && inDomain(n, zone) && inDomain(domain, n))
}

/** Name of a domain relative to its zone: "ad" for ad.maison.lan in maison.lan. */
export function relativeName(domain: string, zone: string): string {
  const d = bareName(domain)
  const z = bareName(zone)
  return d === z ? "@" : inDomain(d, z) ? d.slice(0, -z.length - 1) : d
}

export function formatLatency(ms: number | undefined | null): string {
  if (ms === undefined || ms === null || !Number.isFinite(ms)) return ""
  return ms < 10 ? `${ms.toLocaleString(LOCALE, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} ms` : `${Math.round(ms)} ms`
}

export function hitRate(hits = 0, misses = 0): number | null {
  const total = hits + misses
  return total > 0 ? hits / total : null
}

export const percent = (v: number) => `${Math.round(v * 100)}${PCT}`
