/// <reference types="node" />
import { readFileSync } from "node:fs"
import { describe, expect, it } from "vitest"
import { isLocalName, siteInitial } from "./domain-name"
import { logoColor, logoOfDomain, logoOfService } from "./logos"

describe("logo d'un domaine", () => {
  it.each([
    ["api.github.com", "github"],
    ["WWW.Google.com.", "google"],
    ["r3---sn-abc.googlevideo.com", "youtube"],
    // The closest parent wins.
    ["youtubei.googleapis.com", "youtube"],
    ["fonts.googleapis.com", "google"],
  ])("%s", (name, slug) => {
    expect(logoOfDomain(name)?.slug).toBe(slug)
  })
  it("un nom qui ressemble n'a pas le logo", () => {
    for (const n of ["notgoogle.com", "google.com.exemple.net", "paypal-connexion.com", "com", ""]) expect(logoOfDomain(n)).toBeUndefined()
  })
  it("chaque service avec un logo est dans le catalogue du serveur", () => {
    const go = readFileSync(new URL("../../../internal/blocking/catalog.go", import.meta.url), "utf8")
    const ids = [...go.matchAll(/\{ID: "([^"]+)"/g)].map((m) => m[1])
    expect(ids.length).toBeGreaterThan(20)
    const src = readFileSync(new URL("./logos.ts", import.meta.url), "utf8")
    const known = [...src.slice(src.indexOf("const services")).split("\n}")[0].matchAll(/^ {2}(\w+): si/gm)].map((m) => m[1])
    expect(known.length).toBeGreaterThan(20)
    expect(known.filter((id) => !ids.includes(id))).toEqual([])
    expect(logoOfService("constructor")).toBeUndefined()
  })
})

it("un logo trop sombre ou trop clair prend la couleur du texte", () => {
  expect(logoColor("181717", "dark")).toBe("var(--foreground)") // GitHub
  expect(logoColor("181717", "light")).toBe("#181717")
  expect(logoColor("FFFC00", "light")).toBe("var(--foreground)") // Snapchat
  expect(logoColor("F38020", "light")).toBe("#F38020") // Cloudflare
  expect(logoColor("FFFC00", "dark")).toBe("#FFFC00")
})

it("sans logo : première lettre du site, ou nom du réseau local", () => {
  expect(siteInitial("telemetry.microsoft.com")).toBe("M")
  expect(siteInitial("www.bbc.co.uk")).toBe("B")
  expect(siteInitial("_dns.resolver.exemple.fr.")).toBe("E")
  expect(siteInitial("")).toBe("?")
  for (const n of ["nas.maison.lan", "10.168.192.in-addr.arpa", "imprimante"]) expect(isLocalName(n)).toBe(true)
  expect(isLocalName("exemple.fr")).toBe(false)
})
