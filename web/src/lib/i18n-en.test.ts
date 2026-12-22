import { afterEach, beforeEach, expect, it, vi } from "vitest"

// The language is chosen when the module loads: a fresh copy for each test.
beforeEach(() => {
  vi.resetModules()
  vi.stubGlobal("localStorage", { getItem: () => "en" })
})
afterEach(() => {
  vi.doUnmock("@/locales/en")
  vi.unstubAllGlobals()
})

it("les textes anglais sont là dès la fin du chargement du module", async () => {
  const { lang, t } = await import("./i18n")
  expect(lang).toBe("en")
  expect(t("Annuler")).toBe("Cancel")
})

it("sans les textes anglais, l'interface démarre en français", async () => {
  vi.doMock("@/locales/en", () => {
    throw new Error("Failed to fetch dynamically imported module")
  })
  const { lang, t } = await import("./i18n")
  expect(lang).toBe("fr")
  expect(t("Annuler")).toBe("Annuler")
})
