import type { Dashboard, DashboardScope } from "@/api/types"
import { usageTone } from "@/components/dhcp"
import type { DotTone } from "@/components/status-dot"
import { t } from "./i18n"

/*
 * Health line at the top of the dashboard: one short verdict per service, from
 * the figures of the dashboard only, so it costs no request.
 */

export type HealthItem = { id: "dns" | "forwarders" | "dhcp" | "cluster" | "certificate"; label: string; value: string; tone: DotTone; to: string; adminOnly?: boolean }

/** Tone of a scope: same rules as the DHCP pages (usageTone), the server's `alert` verdict winning. */
export function scopeTone(s: DashboardScope) {
  const tone = usageTone(s.percent, s.alertThreshold || 80)
  if (s.alert) return "alert"
  if (s.alert === false && tone === "alert") return "warning"
  return tone
}

const count = (n: number, one: string, many: string) => t(n > 1 ? many : one, { n })

export function healthItems(d: Dashboard): HealthItem[] {
  const items: HealthItem[] = []

  const listeners = d.setup?.dnsListeners ?? []
  const failed = listeners.filter((l) => l.state !== "listening").length
  items.push({
    id: "dns",
    label: "DNS",
    to: "/interfaces",
    ...(failed > 0
      ? { tone: "error", value: count(failed, "{n} écoute en erreur", "{n} écoutes en erreur") }
      : listeners.length === 0
        ? { tone: "warning", value: t("activé nulle part") }
        : { tone: "ok", value: t("en écoute") }),
  })

  const fwd = d.forwarders ?? []
  const down = fwd.filter((f) => f.healthy === false).length
  items.push({
    id: "forwarders",
    label: t("Redirecteurs"),
    to: "/dns/forwarders",
    ...(fwd.length === 0
      ? d.setup?.recursive
        ? { tone: "ok", value: t("résolution directe") }
        : { tone: "warning", value: t("aucun") }
      : down === 0
        ? { tone: "ok", value: t("{n} en service", { n: fwd.length }) }
        : // Without any of them, only the local zones and the cache still answer.
          { tone: down === fwd.length ? "error" : "warning", value: t("{n} sur {total} en panne", { n: down, total: fwd.length }) }),
  })

  const scopes = d.dhcp?.scopes ?? []
  const full = scopes.filter((s) => scopeTone(s) === "alert").length
  items.push({
    id: "dhcp",
    label: "DHCP",
    to: "/dhcp/scopes",
    ...(scopes.length === 0
      ? { tone: "off", value: t("aucune étendue DHCP") } // a choice: the DHCP may be elsewhere
      : full > 0
        ? { tone: "warning", value: count(full, "{n} étendue presque pleine", "{n} étendues presque pleines") }
        : { tone: "ok", value: t("adresses libres") }),
  })

  const ha = d.ha
  if (ha) {
    // A secondary does not contact a witness container: it says nothing of it.
    const witnessDown = ha.witnessMode !== "none" && !ha.witnessReachable && (ha.witnessChecked || ha.role === "primary")
    const gaps = ha.gaps ?? 0
    items.push({
      id: "cluster",
      label: t("Cluster"),
      to: "/cluster",
      ...(!ha.peerOnline
        ? { tone: "error", value: t("autre nœud hors ligne") }
        : witnessDown
          ? { tone: "warning", value: t("témoin injoignable") }
          : gaps > 0
            ? { tone: "warning", value: count(gaps, "{n} écart", "{n} écarts") }
            : { tone: "ok", value: t("deux nœuds en ligne") }),
    })
  }

  items.push({
    id: "certificate",
    label: t("Certificat"),
    to: "/settings?tab=https",
    adminOnly: true,
    ...(d.setup?.selfSignedCertificate ? { tone: "warning", value: t("auto-signé") } : { tone: "ok", value: t("en place") }),
  })
  return items
}

/** Title of the line: how many points need a look, and whether something is down. */
export function healthSummary(items: HealthItem[]): { tone: DotTone; title: string; text: string } {
  const errors = items.filter((i) => i.tone === "error").length
  const n = errors + items.filter((i) => i.tone === "warning").length
  if (n === 0) return { tone: "ok", title: t("Tout fonctionne"), text: t("Rien à signaler") }
  return {
    tone: errors > 0 ? "error" : "warning",
    title: count(n, "{n} point à regarder", "{n} points à regarder"),
    text: errors > 0 ? t("Un service est en panne") : t("Le service est rendu"),
  }
}
