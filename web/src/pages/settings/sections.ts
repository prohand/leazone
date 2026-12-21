import { Archive, Bell, Boxes, FileDown, Globe, KeyRound, type LucideIcon, Lock, Settings, ShieldCheck } from "lucide-react"
import { t, tr } from "@/lib/i18n"
import { matchesSearch } from "@/lib/search"

/*
 * Sections of the settings page and what each one holds: used by its menu and
 * its search. `target` is the id (or data-testid) of the field or card to show.
 */

export type SettingEntry = { label: string; target: string; keywords?: string }
export type SettingSection = { id: string; label: string; icon: LucideIcon; group: string; entries: SettingEntry[] }

export const settingSections: SettingSection[] = [
  {
    id: "general",
    label: t("Général"),
    icon: Settings,
    group: t("Serveur"),
    entries: [
      { label: t("Adresse publique de l'interface"), target: "gen-url", keywords: tr("url domaine", "url domain") },
      { label: t("Reverse proxies de confiance"), target: "gen-proxies", keywords: "nginx traefik x-forwarded-for" },
      { label: t("Niveau des journaux"), target: "general-settings", keywords: "debug log" },
      { label: t("Port de l'interface web"), target: "node-listen", keywords: tr("https 443 8443 écoute", "https 443 8443 listen") },
      { label: t("Redémarrer Leazone"), target: "node-settings", keywords: "restart" },
      { label: t("Mises à jour de Leazone"), target: "update-card", keywords: "version" },
    ],
  },
  {
    id: "modules",
    label: t("Modules"),
    icon: Boxes,
    group: t("Serveur"),
    entries: [{ label: t("Activer le blocage ou DNSSEC"), target: "modules-card", keywords: tr("publicité module", "ads module") }],
  },
  {
    id: "notifications",
    label: t("Notifications"),
    icon: Bell,
    group: t("Serveur"),
    entries: [
      { label: t("Canaux d'alerte (e-mail, webhook…)"), target: "notify-form", keywords: tr("smtp mail syslog telegram ntfy discord alerte", "smtp mail syslog telegram ntfy discord alert") },
      { label: t("Délai entre deux alertes"), target: "notify-cooldown" },
    ],
  },
  {
    id: "security",
    label: t("Sécurité"),
    icon: ShieldCheck,
    group: t("Accès"),
    entries: [
      { label: t("Second facteur obligatoire (MFA)"), target: "mfa-all", keywords: "totp passkey 2fa" },
      { label: t("Durée des sessions"), target: "max-h", keywords: tr("déconnexion inactivité", "sign out logout inactivity") },
      { label: t("Réseaux autorisés à ouvrir l'interface"), target: "networks", keywords: tr("ip liste pare-feu", "ip list firewall") },
      { label: t("Domaine des passkeys"), target: "rpid", keywords: tr("webauthn rp id origine", "webauthn rp id origin") },
      { label: t("Durée du journal d'audit"), target: "audit-days", keywords: tr("rétention", "retention") },
    ],
  },
  {
    id: "sso",
    label: t("Connexion unique (SSO)"),
    icon: KeyRound,
    group: t("Accès"),
    entries: [
      { label: t("Fournisseur d'identité (OpenID Connect)"), target: "sso-issuer", keywords: tr("oidc authentik keycloak entra azure google sso émetteur", "oidc authentik keycloak entra azure google sso issuer") },
      { label: t("Adresse de retour (redirect URI)"), target: "sso-redirect", keywords: "callback" },
      { label: t("Création automatique des comptes"), target: "sso-create", keywords: tr("provisionnement", "provisioning") },
      { label: t("Rôles selon les groupes"), target: "sso-sync", keywords: tr("claim droits groupe", "claim rights group") },
      { label: t("Second facteur chez le fournisseur"), target: "sso-mfa", keywords: "mfa 2fa acr amr" },
    ],
  },
  {
    id: "https",
    label: "HTTPS",
    icon: Lock,
    group: t("Accès"),
    entries: [
      { label: t("Certificat actuel"), target: "cert-current", keywords: tr("tls empreinte expiration", "tls fingerprint expiry") },
      { label: t("Certificat Let's Encrypt"), target: "acme-provider", keywords: "acme tls" },
      { label: t("Importer un certificat (PEM)"), target: "cert-pem", keywords: tr("clé privée tls", "private key tls") },
    ],
  },
  {
    id: "dns",
    label: "DNS",
    icon: Globe,
    group: t("Réseau"),
    entries: [
      { label: t("Taille et durée du cache"), target: "dns-cache-size", keywords: "ttl" },
      { label: t("Réponses périmées en cas de panne"), target: "dns-stale", keywords: tr("cache internet coupure rfc 8767 stale", "cache internet outage rfc 8767 stale") },
      { label: t("Résolution récursive"), target: "dns-recursive", keywords: tr("racine", "root") },
      { label: t("Réseaux autorisés à résoudre les noms externes"), target: "dns-recursion", keywords: tr("récursion", "recursion") },
      { label: t("Adresses d'écoute en plus"), target: "dns-extra", keywords: "port 53" },
      { label: t("Vider le cache DNS"), target: "dns-status", keywords: "flush" },
      { label: t("Vues : réponses selon le réseau"), target: "dns-views-card", keywords: "split horizon vpn vlan réseau" },
      { label: t("Clés TSIG (mises à jour dynamiques et transferts)"), target: "tsig-card", keywords: "rfc 2136 nsupdate axfr zone secondaire" },
    ],
  },
  {
    id: "backup",
    label: t("Sauvegarde"),
    icon: Archive,
    group: t("Données"),
    entries: [
      { label: t("Télécharger une sauvegarde"), target: "backup-card", keywords: "export" },
      { label: t("Restaurer une sauvegarde"), target: "restore-card", keywords: tr("restauration", "restore") },
      { label: t("Sauvegardes automatiques"), target: "auto-backups", keywords: tr("planifiée quotidienne", "scheduled daily") },
      { label: t("Copies hors du serveur"), target: "backup-destinations", keywords: tr("s3 minio backblaze sftp nas smb nfs distante externe", "s3 minio backblaze sftp nas smb nfs remote external") },
      { label: t("Durée de l'historique des modifications"), target: "history-days", keywords: tr("annuler rétention undo", "undo retention") },
    ],
  },
  {
    id: "import",
    label: t("Import"),
    icon: FileDown,
    group: t("Données"),
    entries: [{ label: t("Importer depuis Technitium"), target: "imp-url", keywords: "migration" }],
  },
]

export type SettingHit = { section: SettingSection; entry: SettingEntry }

/** Settings that match a search: every typed word is found in the name, the keywords or the section. */
export function searchSettings(q: string, sections = settingSections): SettingHit[] {
  const words = q.trim().split(/\s+/).filter(Boolean)
  if (words.length === 0) return []
  return sections.flatMap((section) =>
    section.entries
      .filter((e) => words.every((w) => matchesSearch([e.label, e.keywords, section.label], w)))
      .map((entry) => ({ section, entry })),
  )
}
