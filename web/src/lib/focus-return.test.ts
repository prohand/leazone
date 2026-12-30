import { describe, expect, it } from "vitest"
import { returnFocus, type Dom, type Place } from "./focus-return"

/** Page made of names: what is there, and what takes the focus. */
function page(there: string[], refuse: string[] = [], first: Record<string, string> = {}) {
  let focused = ""
  const dom: Dom<string> = {
    connected: (e) => there.includes(e),
    focus: (e) => {
      if (there.includes(e) && !refuse.includes(e)) focused = e
      return focused === e
    },
    layer: (e) => e === "dialog" || e === "menu",
    firstIn: (e) => first[e],
  }
  return { dom, focused: () => focused }
}

const link: Place<string> = { el: "lien", around: ["nav", "body"] }
const edit: Place<string> = { el: "modifier", around: ["ligne", "tableau", "main", "body"] }
const field: Place<string> = { el: "champ", around: ["dialog", "body"] }

describe("focus après un dialogue", () => {
  it("revient au bouton qui l'a ouvert", () => {
    const p = page(["lien", "modifier", "ligne", "tableau", "main", "body"])
    expect(returnFocus([link, edit, field], "main", p.dom)).toBe("modifier")
    expect(p.focused()).toBe("modifier")
  })
  it("ouvert par un menu : revient au bouton du menu", () => {
    const p = page(["modifier", "ligne", "tableau", "main", "body"])
    expect(returnFocus([edit, { el: "élément", around: ["menu", "body"] }, field], "main", p.dom)).toBe("modifier")
  })
  it("ligne supprimée : va au plus près, sans revenir au lien d'avant", () => {
    const p = page(["lien", "tableau", "tri", "main", "body"], [], { tableau: "tri" })
    expect(returnFocus([link, edit, field], "main", p.dom)).toBe("tri")
  })
  it("plus rien autour : va au contenu de la page", () => {
    const p = page(["lien", "main", "body"])
    expect(returnFocus([link, edit, field], "main", p.dom)).toBe("main")
    expect(returnFocus([edit, field], null, p.dom)).toBeUndefined()
    expect(returnFocus([], "main", p.dom)).toBe("main")
  })
  it("bouton désactivé : va à côté", () => {
    const p = page(["modifier", "ligne", "supprimer", "main", "body"], ["modifier"], { ligne: "supprimer" })
    expect(returnFocus([edit, field], "main", p.dom)).toBe("supprimer")
  })
})
