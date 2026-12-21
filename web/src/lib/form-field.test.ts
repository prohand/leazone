import { createElement as h } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"
import { Field } from "@/components/form-field"

const html = (error: string | undefined, ...children: React.ReactNode[]) =>
  renderToStaticMarkup(h(Field, { label: "IP", htmlFor: "ip", error, children: children.length > 1 ? children : children[0] }))
const invalid = '<input id="ip" aria-describedby="ip-error" aria-invalid="true"/>'

describe("champ de formulaire", () => {
  it("relie l'erreur au contrôle, seul, entouré ou suivi d'autre chose", () => {
    expect(html("Non valide.", h("input", { id: "ip" }))).toContain(invalid)
    expect(html("Non valide.", h("input", { id: "ip" }), false, h("p", null, "aide"))).toContain(invalid)
    expect(html("Non valide.", h("div", null, h("input", { id: "ip" }), h("button", null, "%")))).toContain(invalid)
  })
  it("rien sans erreur", () => {
    expect(html(undefined, h("input", { id: "ip" }), h("p", null, "aide"))).toContain('<input id="ip"/>')
  })
})
