import { describe, expect, it } from "vitest"
import { mergeForm } from "./synced-form"

describe("formulaire et valeurs enregistrées", () => {
  const base = { url: "a", list: ["x"], level: "info" }
  it("suit les valeurs enregistrées quand rien n'est modifié", () => {
    const next = { url: "b", list: ["y"], level: "warn" }
    expect(mergeForm(base, { ...base, list: ["x"] }, next)).toEqual(next)
  })
  it("garde les champs modifiés, met à jour les autres", () => {
    const form = { ...base, url: "tapé" }
    expect(mergeForm(base, form, { url: "b", list: ["y"], level: "info" })).toEqual({ url: "tapé", list: ["y"], level: "info" })
  })
  it("prend la réponse du serveur après un enregistrement", () => {
    const answer = { url: "https://a", list: ["x"], level: "info" }
    expect(mergeForm(base, answer, answer)).toEqual(answer)
  })
})
