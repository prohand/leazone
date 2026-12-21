import { downloadBlob } from "./download"

/** Downloads rows as a CSV file (semicolons and decimal commas, as spreadsheets expect in French). */
export function downloadCsv(filename: string, header: string[], rows: (string | number | null | undefined)[][]) {
  const cell = (v: string | number | null | undefined) => {
    // Decimal comma, as the semicolon separator implies.
    let s = v === null || v === undefined ? "" : typeof v === "number" ? String(v).replace(".", ",") : v
    // A text starting like a formula (=, +, -, @, tab, CR) would run in the spreadsheet: host names, option 82
    // and descriptions come from clients or users. A leading quote makes it plain text.
    if (typeof v === "string" && /^[=+\-@\t\r]/.test(s)) s = "'" + s
    return /[";\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
  }
  const text = [header, ...rows].map((r) => r.map(cell).join(";")).join("\r\n")
  // BOM: spreadsheets then read the file as UTF-8.
  downloadBlob(filename, new Blob(["﻿", text], { type: "text/csv;charset=utf-8" }))
}

/** "2026-12-11": day of a date in local time. */
export function localDay(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0")
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`
}

/** Today: date part of file names. */
export const fileDate = () => localDay(new Date())
