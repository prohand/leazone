import { createElement as h, type ComponentType } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { MemoryRouter } from "react-router"
import { expect, it } from "vitest"
import { qk } from "@/api/queries"
import { TooltipProvider } from "@/components/ui/tooltip"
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
