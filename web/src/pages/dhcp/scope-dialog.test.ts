import { expect, it } from "vitest"
import type { Scope } from "@/api/types"
import { toForm, toInput, validate } from "./scope-dialog"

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

it("étendue : « Autre numéro… » laissé vide est une erreur, pas une étendue sans VLAN", () => {
  const s = { id: "s", name: "LAN", network: "10.0.0.0/24", rangeStart: "10.0.0.10", rangeEnd: "10.0.0.20", ddnsEnabled: false, vlanId: 20 } as Scope
  const f = { ...toForm(s), vlanId: "" }
  expect(validate(f, true)).toHaveProperty("vlanId")
  expect(validate(f)).toEqual({})
  expect(validate(toForm(s), true)).toEqual({})
})
