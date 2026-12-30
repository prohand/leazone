/*
 * English texts of the interface, one file per area. Key: the French source
 * text, as passed to t() (lib/i18n). A missing key shows the French text.
 */

const files = import.meta.glob<Record<string, Record<string, string>>>(["./*.ts", "!./index.ts"], { eager: true })

export const en: Record<string, string> = Object.assign({}, ...Object.values(files).flatMap((f) => Object.values(f)))

/** The texts of the server alone, for lib/server-text. */
export { server, serverNames } from "./server"
