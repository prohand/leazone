import { queryOptions } from "@tanstack/react-query"
import { api } from "./client"
import type { StatsPeriod } from "./types"

/* Shared query keys / options. Pages use these with useQuery. */

export const qk = {
  session: ["session"] as const,
  systemInfo: ["system-info"] as const,
  me: ["me"] as const,
  passkeys: ["me", "passkeys"] as const,
  totp: ["me", "totp"] as const,
  recovery: ["me", "recovery-codes"] as const,
  sessions: ["me", "sessions"] as const,
  tokens: ["me", "tokens"] as const,
  users: ["users"] as const,
  access: ["access"] as const,
  securitySettings: ["settings", "security"] as const,
  ssoSettings: ["settings", "sso"] as const,
  generalSettings: ["settings", "general"] as const,
  update: ["system", "update"] as const,
  clusterSetup: ["cluster", "setup"] as const,
  tls: ["settings", "tls"] as const,
  acme: ["settings", "tls", "acme"] as const,
  notifications: ["settings", "notifications"] as const,
  audit: (filters: Record<string, string>) => ["audit", filters] as const,
  history: ["history"] as const,
  historyList: (q: string, kind: string) => ["history", "list", q, kind] as const,
  historyEntry: (id: string) => ["history", "entry", id] as const,
  historyPreview: (id: string, action: string) => ["history", "preview", id, action] as const,
  interfaces: ["interfaces"] as const,
  dns: ["dns"] as const,
  dnsSettings: ["dns", "settings"] as const,
  dnsStatus: ["dns", "status"] as const,
  zones: ["dns", "zones"] as const,
  zone: (id: string) => ["dns", "zones", id] as const,
  records: (id: string) => ["dns", "zones", id, "records"] as const,
  forwarders: ["dns", "forwarders"] as const,
  dnsViews: ["dns", "views"] as const,
  secondaryZones: ["dns", "secondary-zones"] as const,
  secondaryZone: (id: string) => ["dns", "secondary-zones", id] as const,
  secondaryRecords: (id: string, search: string) => ["dns", "secondary-zones", id, "records", search] as const,
  tsigKeys: ["dns", "tsig-keys"] as const,
  vlans: ["vlans"] as const,
  dhcp: ["dhcp"] as const,
  dhcpStatus: ["dhcp", "status"] as const,
  dhcp6: ["dhcp", "v6", "service"] as const,
  scopes6: ["dhcp", "v6", "scopes"] as const,
  reservations6: ["dhcp", "v6", "reservations"] as const,
  leases6: (f: LeaseFilters) => ["dhcp", "v6", "leases", f] as const,
  scopes: ["dhcp", "scopes"] as const,
  reservations: (scope?: string) => ["dhcp", "reservations", scope ?? ""] as const,
  leasesAll: ["dhcp", "leases"] as const,
  leases: (f: LeaseFilters) => ["dhcp", "leases", f] as const,
  cluster: ["cluster"] as const,
  clusterSettings: ["cluster", "settings"] as const,
  clusterConflicts: ["cluster", "conflicts"] as const,
  modules: ["settings", "modules"] as const,
  blocking: ["blocking"] as const,
  blockingStatus: ["blocking", "status"] as const,
  blockingSettings: ["blocking", "settings"] as const,
  blockLists: ["blocking", "lists"] as const,
  blockRules: ["blocking", "rules"] as const,
  blockPolicies: ["blocking", "policies"] as const,
  blockServices: ["blocking", "services"] as const,
  dnssec: ["dnssec"] as const,
  dnssecZones: ["dnssec", "zones"] as const,
  dnssecZone: (id: string) => ["dnssec", "zones", id] as const,
  dashboard: ["dashboard"] as const,
  stats: (period: string, node: string) => ["stats", period, node] as const,
  logs: ["logs"] as const,
  dnsLogs: (f: object) => ["logs", "dns", f] as const,
  dhcpLogs: (f: object) => ["logs", "dhcp", f] as const,
  logSettings: ["logs", "settings"] as const,
  logStatus: ["logs", "status"] as const,
  backups: ["backups"] as const,
  backupDestinations: ["backup-destinations"] as const,
}

export type LeaseFilters = {
  scope?: string
  vlan?: number
  state?: "offered" | "bound" | "released" | "expired" | "declined"
  all?: boolean
  /** Part of an address, a name... (server side) */
  q?: string
}

export const sessionQuery = queryOptions({
  queryKey: qk.session,
  queryFn: () => api.get("/auth/session"),
  staleTime: 60_000,
  // Coming back to the tab after the idle timeout should land on the login page.
  refetchOnWindowFocus: true,
  retry: 1,
})

export const systemInfoQuery = queryOptions({
  queryKey: qk.systemInfo,
  queryFn: () => api.get("/system/info"),
  staleTime: 5 * 60_000,
})

export const generalSettingsQuery = queryOptions({
  queryKey: qk.generalSettings,
  queryFn: () => api.get("/settings/general"),
})

/** Devices first seen in the last `days` days (new device badge). */
export const newDevicesQuery = (days = 1) =>
  queryOptions({
    queryKey: ["dhcp", "devices", days] as const,
    queryFn: () => api.get("/dhcp/devices", { query: { days } }),
    staleTime: 60_000,
  })

/** Every device known, active or not. */
export const inventoryQuery = queryOptions({
  queryKey: ["dhcp", "inventory"] as const,
  queryFn: () => api.get("/devices"),
  refetchInterval: 30_000,
})

/** One device, by MAC or IP address (404: unknown). */
export const inventoryDeviceQuery = (id: string) =>
  queryOptions({
    queryKey: ["dhcp", "inventory", id] as const,
    queryFn: () => api.get("/devices/{id}", { params: { id } }),
    retry: false,
    staleTime: 30_000,
  })

/** Last check for a new release (admins only). */
export const updateQuery = queryOptions({
  queryKey: qk.update,
  queryFn: () => api.get("/system/update"),
  staleTime: 60 * 60_000,
})

export const dhcp6Query = queryOptions({
  queryKey: qk.dhcp6,
  queryFn: () => api.get("/dhcp/v6"),
  refetchInterval: 30_000,
})

export const scopes6Query = queryOptions({
  queryKey: qk.scopes6,
  queryFn: () => api.get("/dhcp/v6/scopes"),
  refetchInterval: 10_000,
})

export const reservations6Query = queryOptions({
  queryKey: qk.reservations6,
  queryFn: () => api.get("/dhcp/v6/reservations"),
})

export const leases6Query = (f: Omit<LeaseFilters, "vlan">) =>
  queryOptions({
    queryKey: qk.leases6(f),
    queryFn: () =>
      api.get("/dhcp/v6/leases", {
        query: { scope: f.scope, state: f.state === "offered" ? undefined : f.state, all: f.all ? true : undefined, q: f.q },
      }),
    refetchInterval: 5000,
  })

export const clusterSetupQuery = queryOptions({
  queryKey: qk.clusterSetup,
  queryFn: () => api.get("/cluster/setup"),
})

export const meQuery = queryOptions({
  queryKey: qk.me,
  queryFn: () => api.get("/me"),
  staleTime: 30_000,
})

// ---- Phase 2: interfaces and DNS ----

export const interfacesQuery = queryOptions({
  queryKey: qk.interfaces,
  queryFn: () => api.get("/interfaces"),
  // Hot-added VLANs show up without a reload.
  refetchInterval: 5_000,
})

export const dnsStatusQuery = queryOptions({
  queryKey: qk.dnsStatus,
  queryFn: () => api.get("/dns/status"),
  refetchInterval: 10_000,
})

export const dnsSettingsQuery = queryOptions({
  queryKey: qk.dnsSettings,
  queryFn: () => api.get("/dns/settings"),
})

export const dnsViewsQuery = queryOptions({
  queryKey: qk.dnsViews,
  queryFn: () => api.get("/dns/views"),
})

export const zonesQuery = queryOptions({
  queryKey: qk.zones,
  queryFn: () => api.get("/dns/zones"),
})

// The copies change on their own (another server decides): refreshed regularly.
export const secondaryZonesQuery = queryOptions({
  queryKey: qk.secondaryZones,
  queryFn: () => api.get("/dns/secondary-zones"),
  refetchInterval: 15_000,
})

export const secondaryZoneQuery = (id: string) =>
  queryOptions({
    queryKey: qk.secondaryZone(id),
    queryFn: () => api.get("/dns/secondary-zones/{id}", { params: { id } }),
    refetchInterval: (q) => (q.state.data?.status?.refreshing || q.state.data?.status?.state === "empty" ? 2_000 : 15_000),
  })

/** Copied records matching `search`, 1000 at most (`total` counts them all). */
export const secondaryRecordsQuery = (id: string, search: string) =>
  queryOptions({
    queryKey: qk.secondaryRecords(id, search),
    queryFn: () => api.get("/dns/secondary-zones/{id}/records", { params: { id }, query: { search, limit: 1000 } }),
    placeholderData: (prev) => prev,
  })

export const tsigKeysQuery = queryOptions({
  queryKey: qk.tsigKeys,
  queryFn: () => api.get("/dns/tsig-keys"),
})

export const zoneQuery = (id: string) =>
  queryOptions({
    queryKey: qk.zone(id),
    queryFn: () => api.get("/dns/zones/{id}", { params: { id } }),
  })

export const recordsQuery = (id: string) =>
  queryOptions({
    queryKey: qk.records(id),
    queryFn: () => api.get("/dns/zones/{id}/records", { params: { id } }),
  })

export const forwardersQuery = queryOptions({
  queryKey: qk.forwarders,
  queryFn: () => api.get("/dns/forwarders"),
  // Health changes on its own.
  refetchInterval: 15_000,
})

// ---- Phase 3: DHCP and VLANs ----

export const vlansQuery = queryOptions({
  queryKey: qk.vlans,
  queryFn: () => api.get("/vlans"),
  refetchInterval: 10_000,
})

export const dhcpStatusQuery = queryOptions({
  queryKey: qk.dhcpStatus,
  queryFn: () => api.get("/dhcp/status"),
  refetchInterval: 15_000,
})

export const scopesQuery = queryOptions({
  queryKey: qk.scopes,
  queryFn: () => api.get("/dhcp/scopes"),
  // Usage moves with the leases.
  refetchInterval: 10_000,
})

export const reservationsQuery = (scope?: string) =>
  queryOptions({
    queryKey: qk.reservations(scope),
    queryFn: () => api.get("/dhcp/reservations", { query: scope ? { scope } : undefined }),
  })

export const leasesQuery = (f: LeaseFilters) =>
  queryOptions({
    queryKey: qk.leases(f),
    queryFn: () =>
      api.get("/dhcp/leases", {
        query: { scope: f.scope, vlan: f.vlan, state: f.state, all: f.all ? true : undefined, q: f.q },
      }),
    // "Real time" view: clients come and go.
    refetchInterval: 5_000,
  })

/** Leases last given or renewed (dashboard). Under the DHCP key: a change of lease refreshes it. */
export const recentLeasesQuery = (limit: number) =>
  queryOptions({
    queryKey: [...qk.leasesAll, "recent", limit] as const,
    queryFn: () => api.get("/dhcp/leases", { query: { sort: "recent", state: "bound", limit } }),
    refetchInterval: 30_000,
  })

// ---- Phase 4: high availability ----

/**
 * Cluster state. Shared by the read-only banner (every page, 10 s; 60 s
 * without HA) and the Cluster page, which adds its own faster refresh (HA on)
 * while it is open.
 */
export const clusterQuery = queryOptions({
  queryKey: qk.cluster,
  queryFn: () => api.get("/cluster"),
  // Single node (HA not configured): the state hardly changes, poll slowly.
  refetchInterval: (q) => (q.state.data && !q.state.data.enabled ? 60_000 : 10_000),
  // An old backend without /cluster must not break the app (treated as a single node).
  retry: false,
})

export const clusterSettingsQuery = queryOptions({
  queryKey: qk.clusterSettings,
  queryFn: () => api.get("/cluster/settings"),
})

export const clusterConflictsQuery = queryOptions({
  queryKey: qk.clusterConflicts,
  queryFn: () => api.get("/cluster/conflicts"),
})

// ---- Phase 5: optional modules ----

/**
 * Optional modules state (any role). Shared by the sidebar, ⌘K, routes and
 * the dashboard; refreshed now and then so a change made by another admin
 * (or on the other node) shows up without a reload.
 */
export const modulesQuery = queryOptions({
  queryKey: qk.modules,
  queryFn: () => api.get("/settings/modules"),
  staleTime: 30_000,
  refetchInterval: 60_000,
  // An old backend without modules: treated as "all off".
  retry: false,
})

export const blockingStatusQuery = queryOptions({
  queryKey: qk.blockingStatus,
  queryFn: () => api.get("/blocking/status"),
  // Live counters and pause countdown.
  refetchInterval: 5_000,
})

export const blockingSettingsQuery = queryOptions({
  queryKey: qk.blockingSettings,
  queryFn: () => api.get("/blocking/settings"),
})

export const blockListsQuery = queryOptions({
  queryKey: qk.blockLists,
  queryFn: () => api.get("/blocking/lists"),
  // Downloads finish in the background (a new list is fetched at once).
  refetchInterval: 15_000,
})

/** Both kinds at once: the page splits them (and marks allowed domains in the top 10). */
export const blockRulesQuery = queryOptions({
  queryKey: qk.blockRules,
  queryFn: () => api.get("/blocking/rules"),
})

export const blockPoliciesQuery = queryOptions({
  queryKey: qk.blockPolicies,
  queryFn: () => api.get("/blocking/policies"),
})

export const blockServicesQuery = queryOptions({
  queryKey: qk.blockServices,
  queryFn: () => api.get("/blocking/services"),
})

export const dnssecZonesQuery = queryOptions({
  queryKey: qk.dnssecZones,
  queryFn: () => api.get("/dnssec/zones"),
})

export const dnssecZoneQuery = (id: string) =>
  queryOptions({
    queryKey: qk.dnssecZone(id),
    queryFn: () => api.get("/dnssec/zones/{id}", { params: { id } }),
  })

// ---- Phase 6: dashboard, logs, backups ----

/** Dashboard of this node. Fed by the SSE stream (hooks/use-dashboard); polled only as a fallback. */
export const dashboardQuery = queryOptions({
  queryKey: qk.dashboard,
  queryFn: () => api.get("/dashboard"),
})

/** Name of the browser's time zone. The server then knows its clock changes, unlike with the offset of today. */
const timeZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone || undefined

/** Statistics of this node over a period; daily buckets start at local midnight. */
export const statsQuery = (period: StatsPeriod, node = "all") =>
  queryOptions({
    queryKey: qk.stats(period, node),
    queryFn: () => api.get("/stats", { query: { period, node, timeZone: timeZone(), utcOffset: -new Date().getTimezoneOffset() } }),
    refetchInterval: 60_000,
  })

/** Last blocked queries of this node (dashboard). Once a minute: the log is read backwards until enough are found. */
export const recentBlockedQuery = (limit: number) =>
  queryOptions({
    queryKey: ["logs", "dns", "blocked", limit] as const,
    queryFn: () => api.get("/logs/dns", { query: { source: "blocked", limit } }),
    refetchInterval: 60_000,
  })

export const logStatusQuery = queryOptions({
  queryKey: qk.logStatus,
  queryFn: () => api.get("/logs/status"),
  refetchInterval: 30_000,
})

export const logSettingsQuery = queryOptions({
  queryKey: qk.logSettings,
  queryFn: () => api.get("/logs/settings"),
})

export const backupDestinationsQuery = queryOptions({
  queryKey: qk.backupDestinations,
  queryFn: () => api.get("/backup/destinations"),
  // A send runs in the background: follow it closely.
  refetchInterval: (q) => (q.state.data?.items.some((d) => d.sending) ? 2_000 : 30_000),
})

export const backupsQuery = queryOptions({
  queryKey: qk.backups,
  queryFn: () => api.get("/backups"),
})
