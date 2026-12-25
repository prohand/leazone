import { downloadBlob } from "./download"

/** One cell of the CSV file (without the separator). */
export function csvCell(v: string | number | null | undefined): string {
  if (v === null || v === undefined) return ""
  // Decimal comma, as the semicolon separator implies.
  if (typeof v === "number") return String(v).replace(".", ",")
  // A text that starts like a formula (=, +, -, @, tab, CR) would run in the spreadsheet: host names, option 82 and
  // descriptions come from clients or users. A leading quote makes it plain text. Also after each character that a
  // spreadsheet set for another separator takes as the start of a cell, quoted or not.
  // The import of reservations takes these quotes off (dhcpconf.unquoteCSV, same rule): a text that has its own quote
  // there gets one more, else the import would take the user's.
  const s = v.replace(/^(?='*(?:[\t\r]|[\s"]*[=+\-@]))/, "'").replace(/([,;\t\r\n])(?='*[\s"]*[=+\-@])/g, "$1'")
  return /[",;\t\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
}

/** Downloads rows as a CSV file (semicolons and decimal commas, as spreadsheets expect in French). */
export function downloadCsv(filename: string, header: string[], rows: (string | number | null | undefined)[][]) {
  const text = [header, ...rows].map((r) => r.map(csvCell).join(";")).join("\r\n")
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
