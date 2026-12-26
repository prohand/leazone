import { expect, it } from "vitest"
import type { Scope } from "@/api/types"
import { toForm, toInput } from "./scope-dialog"

it("étendue : enregistrer sans rien changer garde les options et les relais", () => {
  const s = {
    id: "s",
    name: "LAN",
    network: "10.0.0.0/24",
    relay: false,
    relayAgents: ["10.255.0.2"],
    options: [{ code: 252, type: "string", value: " http://wpad/ " }],
  } as Scope
  const sent = toInput(toForm(s), s)
  expect(sent.options).toEqual(s.options)
  expect(sent.relayAgents).toEqual(s.relayAgents)
  // With the relay, the list is the one on screen.
  expect(toInput({ ...toForm(s), relay: true, relayAgents: [] }, s).relayAgents).toEqual([])
})
