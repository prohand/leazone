import * as React from "react"
import { renderToString } from "react-dom/server"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { expect, it, vi } from "vitest"
import { qk } from "@/api/queries"

const typed = vi.hoisted(() => ({ from: "", empties: 0 }))
// No DOM here: the second state of the tab that starts empty is the "from" date.
vi.mock("react", async (orig) => {
  const real = await orig<typeof import("react")>()
  const useState = (init?: unknown) => {
    if (init === "" && ++typed.empties === 2) return (real.useState as (v: unknown) => unknown)(typed.from)
    return (real.useState as (v: unknown) => unknown)(init)
  }
  return { ...real, useState, default: { ...real, useState } }
})

const render = async (from: string) => {
  typed.from = from
  typed.empties = 0
  const { AuditTab } = await import("./audit-tab")
  const qc = new QueryClient()
  qc.setQueryData(qk.session, { state: "authenticated", user: { id: "u", username: "a", role: "admin" } })
  return renderToString(React.createElement(QueryClientProvider, { client: qc }, React.createElement(AuditTab)))
}

it("audit : une date normale s'affiche", async () => {
  expect(await render("2026-01-01")).toContain('value="2026-01-01"')
})
it("audit : une année à 5 chiffres ne casse pas la page", async () => {
  const html = await render("20261-01-01")
  expect(html.includes('value="20261-01-01"')).toBe(true)
})
