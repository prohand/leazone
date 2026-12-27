import { createElement as h } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { expect, it } from "vitest"
import { Filters } from "./filters"

const html = (active: number) => renderToStaticMarkup(h(Filters, { active, children: h("i", null, "liste") }))

it("filtres repliés sur un téléphone : le bouton dit combien sont actifs", () => {
  expect(html(2)).toContain("filtres actifs")
  expect(html(0)).not.toContain("actif")
  expect(html(2)).toContain('aria-expanded="false"')
  // Always there on a computer.
  expect(html(0)).toContain("sm:contents")
  expect(html(0)).toContain("<i>liste</i>")
})
