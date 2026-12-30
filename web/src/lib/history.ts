import type { HistoryChange, HistoryEntry } from "@/api/types"
import { actionLabel } from "@/pages/logs/audit-tab"
import { errorMessage } from "./errors"
import { PCT } from "./format"
import { t } from "./i18n"

/* Labels of the configuration history (pages/history). */

export type HistoryKind = "dns" | "dhcp" | "blocking" | "interfaces" | "settings"

export const kindLabel: Record<HistoryKind, string> = {
  dns: t("Zones et redirecteurs DNS"),
  dhcp: t("DHCP et VLAN"),
  blocking: t("Blocage"),
  interfaces: t("Interfaces"),
  settings: t("Paramètres"),
}

/** Name of an action, like in the audit log. */
export const actionName = (action: string) => (actionLabel[action] ? t(actionLabel[action]) : action)

/** What an entry did, in one line. */
export function entryTitle(e: Pick<HistoryEntry, "action" | "undid">): string {
  if (!e.undid) return actionName(e.action)
  if (!e.undid.revert) return t("Annulation : {a}", { a: actionName(e.undid.action) })
  return e.undid.count > 1
    ? t("Retour à un état précédent ({n} modifications annulées)", { n: e.undid.count })
    : t("Retour à un état précédent (1 modification annulée)")
}

/** The server names the actions by their code: « dns.zone.create » becomes « Zone créée ». */
export const undoErrorMessage = (err: unknown) =>
  errorMessage(err).replace(/« ([a-z0-9_]+(?:\.[a-z0-9_]+)+) »/g, (_, a: string) => `« ${actionName(a)} »`)

/** Short state of an entry that cannot be undone. */
export const reasonLabel: Record<NonNullable<HistoryEntry["reason"]>, string> = {
  undone: t("Annulée"),
  restore: t("Restauration"),
  "before-restore": t("Avant une restauration"),
  size: t("Détail non gardé"),
  lost: t("Perdue"),
  empty: t("Sans effet"),
}

export const reasonHelp: Record<NonNullable<HistoryEntry["reason"]>, string> = {
  undone: t("Cette modification est déjà annulée."),
  restore: t("Une restauration remplace toute la configuration : elle ne s'annule pas ici. Restaurez une autre sauvegarde."),
  "before-restore": t("Une sauvegarde a été restaurée depuis : les modifications faites avant ne peuvent plus être annulées."),
  size: t("Le détail n'a pas été gardé (trop de lignes changées d'un coup, ou historique plein) : l'annulation n'est pas possible."),
  lost: t("Cette modification a été perdue lors d'un changement de nœud primaire : elle ne fait plus partie de la configuration."),
  empty: t("Cette action n'a rien changé au final."),
}

const tableLabel: Record<string, string> = {
  zones: t("Zone"),
  secondary_zones: t("Zone secondaire"),
  dns_views: t("Vue DNS"),
  records: t("Enregistrement"),
  forwarders: t("Redirecteur"),
  interface_settings: t("Interface"),
  vlans: "VLAN",
  dhcp_scopes: t("Étendue"),
  dhcp_reservations: t("Réservation"),
  dhcp6_scopes: t("Étendue IPv6"),
  dhcp6_reservations: t("Réservation IPv6"),
  devices: t("Appareil"),
  block_lists: t("Liste de blocage"),
  block_rules: t("Domaine (blocage)"),
  block_policies: t("Règle « où bloquer »"),
  settings: t("Réglages"),
}

const settingsLabel: Record<string, string> = {
  dns: "DNS",
  dhcpv6: "DHCPv6",
  blocking: t("Blocage"),
  blocking_services: t("Services bloqués"),
  modules: t("Modules"),
  logs: t("Journaux"),
}

/** Kind and name of the row of a change. */
export function changeTitle(c: HistoryChange): { kind: string; name: string } {
  const name = c.table === "settings" ? (settingsLabel[c.label] ?? c.label) : c.label
  return { kind: tableLabel[c.table] ?? c.table, name }
}

/** Field names, by "table.field" when the plain name is not enough. */
const fieldLabel: Record<string, string> = {
  name: t("Nom"),
  type: "Type",
  ttl: "TTL",
  enabled: t("Activé"),
  comment: t("Commentaire"),
  description: t("Description"),
  domain: t("Domaine"),
  // zones
  "zones.kind": t("Sens"),
  dnssec_enabled: t("Signée (DNSSEC)"),
  soa_primary_ns: t("Serveur de noms principal (SOA)"),
  soa_admin_email: t("E-mail de contact (SOA)"),
  soa_refresh: t("Rafraîchissement (SOA)"),
  soa_retry: t("Nouvel essai (SOA)"),
  soa_expire: t("Expiration (SOA)"),
  soa_minimum: t("TTL négatif (SOA)"),
  // records
  ip: t("Adresse IP"),
  target: t("Cible"),
  host: t("Hôte"),
  preference: t("Préférence"),
  exchange: t("Serveur de messagerie"),
  text: t("Texte"),
  priority: t("Priorité"),
  weight: t("Poids"),
  port: "Port",
  flags: t("Drapeaux"),
  tag: t("Étiquette"),
  value: t("Valeur"),
  params: t("Paramètres (SvcParams)"),
  "records.usage": t("Rôle"),
  "records.selector": t("Partie comparée"),
  "records.matchingType": t("Forme"),
  "records.certificate": t("Données"),
  "records.algorithm": t("Type de clé"),
  "records.fingerprintType": t("Type d'empreinte"),
  "records.fingerprint": t("Empreinte"),
  "records.order": t("Ordre"),
  "records.naptrFlags": t("Drapeaux"),
  "records.service": t("Service"),
  "records.regexp": t("Expression"),
  "records.replacement": t("Nom de remplacement"),
  "records.uri": t("Adresse web"),
  view_id: t("Vue"),
  // secondary zones
  primaries: t("Serveurs primaires"),
  tsig_key_id: t("Clé TSIG"),
  // views
  networks: t("Réseaux"),
  // forwarders
  position: t("Position"),
  protocol: t("Protocole"),
  address: t("Adresse IP"),
  tls_server_name: t("Nom TLS du serveur"),
  tls_verify: t("Vérifier le certificat"),
  doh_url: t("URL DoH"),
  // interfaces, VLAN
  if_name: "Interface",
  dns_enabled: t("DNS activé"),
  dhcp_enabled: t("DHCP activé"),
  vlan_id: t("Numéro de VLAN"),
  // scopes, reservations
  network: t("Réseau"),
  range_start: t("Début de plage"),
  range_end: t("Fin de plage"),
  exclusions: t("Exclusions"),
  lease_time: t("Durée du bail"),
  gateway: t("Passerelle"),
  dns_servers: t("Serveurs DNS"),
  ntp_servers: t("Serveurs NTP"),
  options: t("Options"),
  relay: t("Par relais"),
  relay_agents: t("Agents relais supplémentaires"),
  ddns_enabled: t("Noms DNS automatiques"),
  ddns_domain: t("Domaine DNS"),
  ping_check: t("Ping avant d'attribuer"),
  alert_threshold: t("Seuil d'alerte"),
  next_server: t("Serveur de démarrage"),
  boot_file: t("Fichier de démarrage"),
  classes: t("Classes de clients"),
  known_clients_only: t("Clients connus seulement"),
  scope_id: t("Étendue"),
  mac: t("Adresse MAC"),
  client_id: t("Identifiant client"),
  hostname: t("Nom d'hôte"),
  // IPv6 scopes, reservations
  preferred: t("Durée préférée"),
  valid: t("Durée de validité"),
  rapid_commit: t("Attribution rapide"),
  duid: "DUID",
  // devices
  note: t("Note"),
  tags: t("Étiquettes"),
  forgotten_at: t("Oublié"),
  // blocking
  url: t("Adresse (URL)"),
  format: "Format",
  "block_rules.kind": t("Effet"),
  target_kind: t("Type de cible"),
  schedule: t("Horaires"),
  // settings
  cacheSize: t("Taille du cache (entrées)"),
  cacheMinTtl: t("TTL minimum (secondes)"),
  cacheMaxTtl: t("TTL maximum (secondes)"),
  cacheNegativeMaxTtl: t("TTL négatif maximum (secondes)"),
  recursionNetworks: t("Réseaux autorisés pour la récursion"),
  extraListenAddresses: t("Adresses d'écoute supplémentaires"),
  recursive: t("Résolution récursive"),
  prefetch: t("Renouveler le cache avant expiration"),
  forwarderMode: t("Ordre des redirecteurs globaux"),
  dns64: "DNS64",
  dns64Prefix: t("DNS64 : préfixe"),
  dns64Networks: t("DNS64 : réseaux concernés"),
  serveStale: t("Réponses périmées en cas de panne"),
  staleMaxAge: t("Âge maximum d'une réponse périmée (secondes)"),
  rebindProtection: t("Refuser les adresses privées données par Internet"),
  rebindExceptions: t("Domaines qui gardent leurs adresses privées"),
  dot: t("DNS chiffré par TLS (DoT, port 853)"),
  doh: t("DNS chiffré par HTTPS (DoH)"),
  interfaces: t("Interfaces"),
  dnsServers: t("Serveurs DNS"),
  domains: t("Domaines de recherche"),
  refreshHours: t("Rafraîchissement (heures)"),
  responseMode: t("Réponse pour un domaine bloqué"),
  defaultEnabled: t("Bloquer partout par défaut"),
  blocking: t("Blocage"),
  dnssec: "DNSSEC",
  global: t("Partout, à toute heure"),
  rules: t("Règles"),
  dnssecValidation: t("Validation DNSSEC"),
  dnsQueries: t("Journal des requêtes DNS"),
  dhcpEvents: t("Journal des événements DHCP"),
  retentionDays: t("Conservation des journaux (jours)"),
  maxSizeMb: t("Taille maximum des journaux (Mo)"),
  historyDays: t("Conservation de l'historique (jours)"),
}

const fieldOrder = Object.keys(fieldLabel)
const rank = (table: string, name: string) => {
  const i = Math.max(fieldOrder.indexOf(`${table}.${name}`), fieldOrder.indexOf(name))
  return i < 0 ? fieldOrder.length : i
}

/** Fields in the order of the labels above (name first), not in alphabetical order. */
export const sortFields = (c: HistoryChange) => [...c.fields].sort((a, b) => rank(c.table, a.name) - rank(c.table, b.name))

export const fieldName = (table: string, name: string) => fieldLabel[`${table}.${name}`] ?? fieldLabel[name] ?? name

/** Columns that hold 0 or 1. */
const flags = new Set(["enabled", "dnssec_enabled", "tls_verify", "dns_enabled", "dhcp_enabled", "relay", "ddns_enabled", "ping_check", "known_clients_only", "rapid_commit", "forgotten_at"])

const words: Record<string, string> = {
  "zones.kind.primary": t("directe"),
  "zones.kind.reverse": t("inverse"),
  "block_rules.kind.deny": t("bloqué"),
  "block_rules.kind.allow": t("autorisé"),
  "block_policies.target_kind.interface": "Interface",
  "block_policies.target_kind.vlan": "VLAN",
  "block_policies.target_kind.network": t("Réseau"),
  "settings.responseMode.nxdomain": "NXDOMAIN",
  "settings.forwarderMode.order": t("ordre de la liste"),
  "settings.forwarderMode.fastest": t("le plus rapide d'abord"),
  "settings.responseMode.null-ip": t("adresse nulle (0.0.0.0)"),
}

const days = [t("lun."), t("mar."), t("mer."), t("jeu."), t("ven."), t("sam."), t("dim.")]

type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v)

/** 3600 -> "1 h", 5400 -> "1 h 30 min". */
function duration(s: number): string {
  const parts: string[] = []
  for (const [unit, size] of [[t("j"), 86400], ["h", 3600], ["min", 60], ["s", 1]] as const) {
    const n = Math.floor(s / size)
    if (n > 0) parts.push(`${n} ${unit}`)
    s -= n * size
  }
  return parts.join(" ") || "0 s"
}

/** Text of a value of the history. */
export function formatValue(table: string, name: string, v: unknown): string {
  // A settings row that does not exist yet, or a field added later: the server uses its default.
  if (v === null || v === undefined) return table === "settings" ? t("valeur par défaut") : t("vide")
  if (typeof v === "boolean" || (flags.has(name) && typeof v === "number")) return v ? t("oui") : t("non")
  if (typeof v === "number") {
    if (name === "lease_time" || name === "preferred" || name === "valid") return duration(v)
    if (name === "alert_threshold") return `${v}${PCT}`
    return String(v)
  }
  if (typeof v === "string") return words[`${table}.${name}.${v}`] ?? (v === "" ? t("vide") : v)
  if (Array.isArray(v)) return v.length === 0 ? t("vide") : v.map((x) => formatItem(x)).join(", ")
  if (isObj(v) && name === "schedule") {
    const list = Array.isArray(v.days) ? v.days.map((d) => days[Number(d) - 1] ?? String(d)).join(" ") : ""
    return `${list} ${String(v.from ?? "")} – ${String(v.to ?? "")}`.trim()
  }
  if (isObj(v) && "safeSearch" in v) return serviceSet(v)
  return JSON.stringify(v)
}

/** Services blocked and searches filtered, by their ids: "tiktok, youtube; google". */
function serviceSet(v: Obj): string {
  const services = Array.isArray(v.services) ? v.services.join(", ") : ""
  const safe = isObj(v.safeSearch)
    ? Object.entries(v.safeSearch)
        .filter(([, on]) => on)
        .map(([k, on]) => (on === true ? k : `${k} ${String(on)}`))
        .join(", ")
    : ""
  return [services, safe && `${t("Recherche sécurisée")} : ${safe}`].filter(Boolean).join(" · ") || t("vide")
}

function formatItem(x: unknown): string {
  if (!isObj(x)) return String(x)
  if ("safeSearch" in x) {
    const kind = String(x.targetKind)
    const where = kind === "all" ? t("Partout") : `${words[`block_policies.target_kind.${kind}`] ?? kind} ${String(x.target)}`
    const hours = x.schedule ? `, ${formatValue("", "schedule", x.schedule)}` : ""
    return `${where} (${serviceSet(x)}${hours}${x.enabled === false ? `, ${t("désactivé")}` : ""})`
  }
  if ("start" in x && "end" in x) return `${String(x.start)} – ${String(x.end)}` // exclusion
  if ("code" in x && "value" in x) return `${String(x.code)} = ${String(x.value)}` // DHCP option
  // DHCP class: what is set, its name first.
  const { name, ...rest } = x
  const set = Object.entries(rest).filter(([, v]) => v !== "" && v !== null && !(Array.isArray(v) && v.length === 0))
  const more = set.map(([k, v]) => `${k} ${Array.isArray(v) ? v.map(formatItem).join("/") : String(v)}`).join("; ")
  return `${String(name ?? "")}${more && ` (${more})`}`
}
