/// <reference types="node" />
import { readFileSync } from "node:fs"
import { describe, expect, it } from "vitest"
import { cellClass } from "@/pages/dhcp/scope-map"

/* Text colours of the theme stay readable (WCAG AA, 4.5:1) on the backgrounds they are used on. */

const css = readFileSync(new URL("../index.css", import.meta.url), "utf8")

type Rgb = [number, number, number]

/** Value of an opaque `--name: oklch(l c h)` in a block, as sRGB (0..1). */
function token(selector: string, name: string): Rgb {
  const block = css.slice(css.indexOf(`\n${selector} {`)).split("\n}")[0]
  const m = new RegExp(`--${name}: oklch\\(([\\d.]+) ([\\d.]+) ([\\d.]+)\\)`).exec(block)
  if (!m) throw new Error(`--${name} not found in ${selector}`)
  const [l, c, h] = m.slice(1).map(Number)
  const a = c * Math.cos((h * Math.PI) / 180)
  const b = c * Math.sin((h * Math.PI) / 180)
  const L = (l + 0.3963377774 * a + 0.2158037573 * b) ** 3
  const M = (l - 0.1055613458 * a - 0.0638541728 * b) ** 3
  const S = (l - 0.0894841775 * a - 1.291485548 * b) ** 3
  const linear = [
    4.0767416621 * L - 3.3077115913 * M + 0.2309699292 * S,
    -1.2684380046 * L + 2.6097574011 * M - 0.3413193965 * S,
    -0.0041960863 * L - 0.7034186147 * M + 1.707614701 * S,
  ]
  return linear.map((v) => {
    const x = Math.min(1, Math.max(0, v))
    return x <= 0.0031308 ? 12.92 * x : 1.055 * x ** (1 / 2.4) - 0.055
  }) as Rgb
}

const over = (top: Rgb, alpha: number, under: Rgb) => top.map((v, i) => v * alpha + under[i] * (1 - alpha)) as Rgb

function contrast(a: Rgb, b: Rgb): number {
  const lum = (c: Rgb) => {
    const [r, g, bl] = c.map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4))
    return 0.2126 * r + 0.7152 * g + 0.0722 * bl
  }
  const [x, y] = [lum(a), lum(b)]
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05)
}

describe.each([":root", ".dark"])("couleurs de texte lisibles (%s)", (theme) => {
  const get = (name: string) => token(theme, name)

  it.each(["warning", "success", "destructive"])("%s, sur une carte, sur la page et sur son propre fond teinté", (name) => {
    const text = get(name)
    for (const base of [get("card"), get("background")]) {
      expect(contrast(text, base)).toBeGreaterThanOrEqual(4.5)
      expect(contrast(text, over(text, 0.1, base))).toBeGreaterThanOrEqual(4.5)
    }
    // Badges and icons at 15 % are on cards.
    expect(contrast(text, over(text, 0.15, get("card")))).toBeGreaterThanOrEqual(4.5)
  })

  it("texte gris, sur une carte, sur la page et sur un fond gris", () => {
    for (const base of ["card", "background", "muted"]) expect(contrast(get("muted-foreground"), get(base))).toBeGreaterThanOrEqual(4.5)
  })

  it("carte d'une étendue : adresses réseau et diffusion", () => {
    expect(cellClass.network).toContain("bg-muted-foreground/30")
    const text = cellClass.network.includes("text-foreground") ? "foreground" : "muted-foreground"
    expect(contrast(get(text), over(get("muted-foreground"), 0.3, get("card")))).toBeGreaterThanOrEqual(4.5)
  })

  it("menu", () => {
    expect(contrast(get("sidebar-foreground"), get("sidebar"))).toBeGreaterThanOrEqual(4.5)
    expect(contrast(over(get("sidebar-foreground"), 0.7, get("sidebar")), get("sidebar"))).toBeGreaterThanOrEqual(4.5)
    expect(contrast(get("sidebar-accent-foreground"), get("sidebar-accent"))).toBeGreaterThanOrEqual(4.5)
  })
})
