import type { LucideIcon } from "lucide-react"
import {
  BookmarkCheck,
  ChartColumn,
  EthernetPort,
  Forward,
  Globe,
  History,
  Layers,
  LayoutDashboard,
  MonitorSmartphone,
  Network,
  ScrollText,
  Server,
  Settings,
  ShieldBan,
  ShieldCheck,
  Timer,
  UserRound,
  Users,
} from "lucide-react"
import type { Role } from "@/api/types"
import type { ModuleName } from "./modules"
import { can } from "./permissions"
import { t } from "./i18n"

export type NavItem = {
  title: string
  path: string
  icon: LucideIcon
  adminOnly?: boolean
  module?: ModuleName
  /** Extra words for the ⌘K search. */
  keywords?: string[]
}

export type NavGroup = { label: string; items: NavItem[] }

export const navGroups: NavGroup[] = [
  {
    label: t("Vue d'ensemble"),
    items: [
      { title: t("Tableau de bord"), path: "/", icon: LayoutDashboard, keywords: ["accueil", "dashboard", "home"] },
      { title: t("Statistiques"), path: "/stats", icon: ChartColumn, keywords: ["graphiques", "historique", "NXDOMAIN", "latence", "top", "remplissage", "charts", "history", "latency", "usage"] },
      { title: t("Appareils"), path: "/devices", icon: MonitorSmartphone, keywords: ["inventaire", "machines", "clients", "fabricant", "MAC", "étiquettes", "inventory", "manufacturer", "tags"] },
      { title: t("Interfaces"), path: "/interfaces", icon: EthernetPort, keywords: ["réseau", "carte", "network", "card"] },
      { title: "VLAN", path: "/vlans", icon: Layers },
    ],
  },
  {
    label: "DNS",
    items: [
      { title: t("Zones DNS"), path: "/dns/zones", icon: Globe, keywords: ["enregistrements", "domaine", "records", "domain"] },
      { title: t("Redirecteurs"), path: "/dns/forwarders", icon: Forward, keywords: ["forwarders", "DoH", "DoT"] },
      { title: t("Blocage"), path: "/blocking", icon: ShieldBan, module: "blocking", keywords: ["publicité", "pub", "traqueurs", "adblock", "liste noire", "ads", "trackers", "deny list"] },
      { title: "DNSSEC", path: "/dnssec", icon: ShieldCheck, module: "dnssec", keywords: ["signature", "DS", "clés", "KSK", "ZSK", "keys"] },
    ],
  },
  {
    label: "DHCP",
    items: [
      { title: t("Étendues"), path: "/dhcp/scopes", icon: Network, keywords: ["scopes", "plages", "ranges", "IPv6"] },
      { title: t("Baux"), path: "/dhcp/leases", icon: Timer, keywords: ["leases", "clients", "IPv6"] },
      { title: t("Réservations"), path: "/dhcp/reservations", icon: BookmarkCheck, keywords: ["IP fixe", "MAC", "fixed IP"] },
    ],
  },
  {
    label: t("Système"),
    items: [
      { title: "Cluster", path: "/cluster", icon: Server, keywords: ["HA", "haute disponibilité", "témoin", "high availability", "witness"] },
      { title: t("Journaux"), path: "/logs", icon: ScrollText, keywords: ["audit", "logs", "requêtes", "DHCP", "historique", "queries", "history"] },
      { title: t("Historique"), path: "/history", icon: History, adminOnly: true, keywords: ["modifications", "annuler", "undo", "revenir", "configuration", "changes", "revert"] },
      { title: t("Utilisateurs"), path: "/users", icon: Users, adminOnly: true, keywords: ["comptes", "accounts"] },
      { title: t("Paramètres"), path: "/settings", icon: Settings, adminOnly: true, keywords: ["sécurité", "HTTPS", "certificat", "sauvegarde", "restaurer", "notifications", "alertes", "security", "certificate", "backup", "restore", "alerts"] },
    ],
  },
]

/** Modules that are on (from useModules()). */
export type EnabledModules = Partial<Record<ModuleName, boolean>>

export function isVisible(item: NavItem, role: Role | undefined, modules: EnabledModules) {
  if (item.module && !modules[item.module]) return false
  if (item.adminOnly && !can(role, "admin")) return false
  return true
}

export function visibleGroups(role: Role | undefined, modules: EnabledModules): NavGroup[] {
  return navGroups
    .map((g) => ({ ...g, items: g.items.filter((i) => isVisible(i, role, modules)) }))
    .filter((g) => g.items.length > 0)
}

/** Nav item of a path: exact match, else the deepest parent (e.g. /dns/zones/42 -> Zones DNS). */
export function findNavItem(path: string): NavItem | undefined {
  let best: NavItem | undefined
  for (const g of navGroups)
    for (const i of g.items) {
      if (i.path === path) return i
      if (i.path !== "/" && path.startsWith(i.path + "/") && (!best || i.path.length > best.path.length)) best = i
    }
  return best
}

/** Icon of a page: the one of the menu, or of the pages reached from elsewhere. */
export function pageIcon(path: string): LucideIcon | undefined {
  if (path === "/account") return UserRound
  if (path.startsWith("/clients/")) return MonitorSmartphone
  return findNavItem(path)?.icon
}
