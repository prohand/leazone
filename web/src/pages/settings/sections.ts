import { Archive, Bell, Boxes, FileDown, Globe, KeyRound, type LucideIcon, Lock, Settings, ShieldCheck } from "lucide-react"
import { t } from "@/lib/i18n"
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
      { label: t("Adresse publique de l'interface"), target: "gen-url", keywords: "url domaine" },
      { label: t("Reverse proxies de confiance"), target: "gen-proxies", keywords: "nginx traefik x-forwarded-for" },
      { label: t("Niveau des journaux"), target: "general-settings", keywords: "debug log" },
      { label: t("Port de l'interface web"), target: "node-listen", keywords: "https 443 8443 écoute" },
      { label: t("Redémarrer Leazone"), target: "node-settings", keywords: "restart" },
      { label: t("Mises à jour de Leazone"), target: "update-card", keywords: "version" },
    ],
  },
  {
    id: "modules",
    label: t("Modules"),
    icon: Boxes,
    group: t("Serveur"),
    entries: [{ label: t("Activer le blocage ou DNSSEC"), target: "modules-card", keywords: "publicité module" }],
  },
  {
    id: "notifications",
    label: t("Notifications"),
    icon: Bell,
    group: t("Serveur"),
    entries: [
      { label: t("Canaux d'alerte (e-mail, webhook…)"), target: "notify-form", keywords: "smtp mail syslog telegram ntfy discord alerte" },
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
      { label: t("Durée des sessions"), target: "max-h", keywords: "déconnexion inactivité" },
      { label: t("Réseaux autorisés à ouvrir l'interface"), target: "networks", keywords: "ip liste pare-feu" },
      { label: t("Domaine des passkeys"), target: "rpid", keywords: "webauthn rp id origine" },
      { label: t("Durée du journal d'audit"), target: "audit-days", keywords: "rétention" },
    ],
  },
  {
    id: "sso",
    label: t("Connexion unique (SSO)"),
    icon: KeyRound,
    group: t("Accès"),
    entries: [
      { label: t("Fournisseur d'identité (OpenID Connect)"), target: "sso-issuer", keywords: "oidc authentik keycloak entra azure google sso émetteur" },
      { label: t("Adresse de retour (redirect URI)"), target: "sso-redirect", keywords: "callback" },
      { label: t("Création automatique des comptes"), target: "sso-create", keywords: "provisionnement" },
      { label: t("Rôles selon les groupes"), target: "sso-sync", keywords: "claim droits groupe" },
      { label: t("Second facteur chez le fournisseur"), target: "sso-mfa", keywords: "mfa 2fa acr amr" },
    ],
  },
  {
    id: "https",
    label: "HTTPS",
    icon: Lock,
    group: t("Accès"),
    entries: [
      { label: t("Certificat actuel"), target: "cert-current", keywords: "tls empreinte expiration" },
      { label: t("Certificat Let's Encrypt"), target: "acme-provider", keywords: "acme tls" },
      { label: t("Importer un certificat (PEM)"), target: "cert-pem", keywords: "clé privée tls" },
    ],
  },
  {
    id: "dns",
    label: "DNS",
    icon: Globe,
    group: t("Réseau"),
    entries: [
      { label: t("Taille et durée du cache"), target: "dns-cache-size", keywords: "ttl" },
      { label: t("Résolution récursive"), target: "dns-recursive", keywords: "racine" },
      { label: t("Réseaux autorisés à résoudre les noms externes"), target: "dns-recursion", keywords: "récursion" },
      { label: t("Adresses d'écoute en plus"), target: "dns-extra", keywords: "port 53" },
      { label: t("Vider le cache DNS"), target: "dns-status", keywords: "flush" },
      { label: t("Clés TSIG (mises à jour dynamiques)"), target: "tsig-card", keywords: "rfc 2136 nsupdate" },
    ],
  },
  {
    id: "backup",
    label: t("Sauvegarde"),
    icon: Archive,
    group: t("Données"),
    entries: [
      { label: t("Télécharger une sauvegarde"), target: "backup-card", keywords: "export" },
      { label: t("Restaurer une sauvegarde"), target: "restore-card", keywords: "restauration" },
      { label: t("Sauvegardes automatiques"), target: "auto-backups", keywords: "planifiée quotidienne" },
      { label: t("Copies hors du serveur"), target: "backup-destinations", keywords: "s3 minio backblaze sftp nas smb nfs distante externe" },
      { label: t("Durée de l'historique des modifications"), target: "history-days", keywords: "annuler rétention undo" },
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
