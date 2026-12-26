/*
 * Language of the interface. The source texts are written in French: t()
 * returns the English text when the interface is in English and the text
 * is translated (locales/en), else the French one. The choice is kept in
 * this browser; changing it reloads the page (every formatter and module
 * level label is built once, at load).
 */

export type Lang = "fr" | "en"

const KEY = "leazone.lang"

export const languages: { id: Lang; label: string }[] = [
  { id: "fr", label: "Français" },
  { id: "en", label: "English" },
]

/** French unless English was chosen in this browser (login page or account menu). */
function detect(): Lang {
  try {
    if (localStorage.getItem(KEY) === "en") return "en"
  } catch {
    // storage blocked
  }
  return "fr"
}

/*
 * The English texts are only downloaded in English. t() is called while the
 * modules load: they must be there before (top-level await). Without them
 * (download failed), the interface starts in French.
 */
const locale =
  detect() === "en"
    ? await import("@/locales/en").then(
        (m) => m,
        () => undefined,
      )
    : undefined
const en: Record<string, string> | undefined = locale?.en

/** English texts of the server (lib/server-text); undefined in French. */
export const serverTexts = locale && { messages: locale.server, names: locale.serverNames }

/** Language of this page load. */
export const lang: Lang = en ? "en" : "fr"

/** Saves the choice and reloads the page in that language. */
export function setLang(l: Lang) {
  if (l === lang) return
  try {
    localStorage.setItem(KEY, l)
  } catch {
    // storage blocked: the choice lasts for this load only
  }
  window.location.reload()
}

type Vars = Record<string, string | number>

/** Replaces {name} by vars.name. */
export function fill(text: string, vars?: Vars): string {
  if (!vars) return text
  return text.replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m))
}

/** Text in the language of the interface (French source text as key). */
export function t(fr: string, vars?: Vars): string {
  return fill(en?.[fr] ?? fr, vars)
}

/** Picks between the two languages for texts that are not a simple string (plurals...). */
export function tr<T>(fr: T, enText: T): T {
  return lang === "en" ? enText : fr
}
