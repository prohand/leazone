import { describe, expect, it } from "vitest"
import { quoteTxt, txtLines, txtStrings, txtText } from "./txt"

describe("chaînes d'un TXT", () => {
  it("un enregistrement non modifié est renvoyé tel quel", () => {
    for (const s of [
      '"txtvers=1" "rp=ipp/print" "note=Bureau du 1er étage"',
      '"" ""',
      '"a" ""',
      '" bord" "fin "',
      String.raw`"a\" \"b" "c:\\temp" "\"cité\""`,
      String.raw`"\000\255" "tab\009" "\\065" "x\\\\009"`,
    ]) {
      expect(txtStrings(txtLines(s))).toBe(s)
    }
  })
  it("une chaîne par ligne, sans guillemets inutiles", () => {
    expect(txtLines('"a=1" "b=du texte" "" "c:\\\\x"')).toBe('a=1\nb=du texte\n""\nc:\\x')
    expect(txtLines(String.raw`"\\065"`)).toBe(String.raw`\065`)
  })
  it("lignes tapées", () => {
    expect(txtStrings(' a=1 \r\n\n dit "oui"\n""\n"b c"')).toBe(String.raw`"a=1" "dit \"oui\"" "" "b c"`)
    expect(txtStrings("  \n")).toBe("")
  })
  it("texte complet", () => {
    expect(txtText('a=1\nb "c"\n""\n"\\195" "\\169 d"')).toBe('a=1b "c"é d')
    expect(txtText("")).toBe("")
  })
  it("un texte entier entre guillemets", () => {
    expect(quoteTxt('a "b"\\\n')).toBe(String.raw`"a \"b\"\\\010"`)
    expect(quoteTxt("")).toBe('""')
  })
})
