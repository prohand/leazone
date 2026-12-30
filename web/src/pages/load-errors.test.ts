import { createElement as h, type ComponentType } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { MemoryRouter, Route, Routes } from "react-router"
import { expect, it } from "vitest"
import { leases6Query, leasesQuery, qk, reservationsQuery } from "@/api/queries"
import { TooltipProvider } from "@/components/ui/tooltip"
import ClientPage from "./clients"
import { Dhcp6Card } from "./dhcp/dhcp6-card"
import { DnsTab } from "./logs/dns-tab"

/** First render of a page whose query `key` failed last time. */
function html(page: ComponentType, key: readonly unknown[], data?: unknown) {
  const qc = new QueryClient({ defaultOptions: { queries: { retryOnMount: false, staleTime: Infinity } } })
  const q = qc.getQueryCache().build(qc, { queryKey: key })
  q.setState({ data, status: "error", error: new Error("serveur injoignable") })
  return renderToStaticMarkup(
    h(QueryClientProvider, { client: qc }, h(MemoryRouter, null, h(TooltipProvider, null, h(page)))),
  )
}

it("journal DNS : une mise à jour en échec se voit, les lignes restent", () => {
  const key = qk.dnsLogs({ q: "", client: "", type: "", rcode: "", source: "", cname: false, period: "1h", from: "", to: "" })
  const page = html(DnsTab, key, { pages: [{ items: [{ id: 1, name: "www.test.lan.", client: "10.0.0.5" }] }], pageParams: [undefined] })
  expect(page).toContain("www.test.lan.")
  expect(page).toContain("Chargement impossible : serveur injoignable")
})

it("carte DHCPv6 : un échec de chargement se voit", () => {
  expect(html(Dhcp6Card, qk.dhcp6)).toContain("Chargement impossible : serveur injoignable")
})

it("fiche client : un journal illisible n'est pas « aucune requête »", () => {
  const ip = "10.0.0.5"
  const mac = "02:00:00:00:00:05"
  const qc = new QueryClient({ defaultOptions: { queries: { retryOnMount: false, staleTime: Infinity } } })
  const lease = { ip, mac, scopeId: "s1", state: "bound", starts: "2026-01-01T00:00:00Z", ends: "2026-01-02T00:00:00Z" }
  const f = { all: true, q: mac }
  qc.setQueryData(leasesQuery(f).queryKey as readonly unknown[], { items: [lease] })
  qc.setQueryData(leases6Query(f).queryKey as readonly unknown[], { items: [] })
  qc.setQueryData(reservationsQuery().queryKey as readonly unknown[], { items: [] })
  for (const key of [
    [ip, "dns"],
    [mac, "dhcp"],
  ])
    qc.getQueryCache()
      .build(qc, { queryKey: [...qk.logs, "client", ...key] })
      .setState({ status: "error", error: new Error("serveur injoignable") })
  const route = h(Route, { path: "/clients/:id", element: h(ClientPage) })
  const router = h(MemoryRouter, { initialEntries: [`/clients/${mac}`] }, h(TooltipProvider, null, h(Routes, null, route)))
  const page = renderToStaticMarkup(h(QueryClientProvider, { client: qc }, router))
  // Most asked domains, last queries and DHCP history.
  expect(page.split("Chargement impossible : serveur injoignable")).toHaveLength(4)
  expect(page).not.toContain("Aucune requête récente")
})
