import { describe, expect, it } from "vitest"

/*
 * What was typed is not lost without a question: every dialog with a field
 * uses useDiscardGuard, and every form of a page useUnsavedChanges, or is here
 * with the reason.
 */

const EXCEPTIONS: Record<string, string> = {
  "components/step-up.tsx": "password or code asked again",
  "components/dns-lookup.tsx": "nothing to save",
  "components/passkey-register.tsx": "name of a passkey about to be created",
  "components/totp-setup.tsx": "code of the application",
  "pages/login.tsx": "before the login",
  "pages/login-mfa.tsx": "before the login",
  "pages/setup.tsx": "first start",
  "pages/account/profile-tab.tsx": "passwords only",
  "pages/blocking/check-card.tsx": "nothing to save",
  "pages/dns/cache-flush.tsx": "nothing to save",
  "pages/dns/lookup-panel.tsx": "nothing to save",
}

const files = import.meta.glob("../**/*.tsx", { query: "?raw", import: "default", eager: true }) as Record<string, string>
const name = (path: string) => path.replace(/^\.\.?\//, "").replace(/^(?!components|pages|lib)/, "components/")

describe("saisie non enregistrée", () => {
  const forms = Object.entries(files).filter(([, s]) => /<form\b|useSyncedForm\(/.test(s))
  it("chaque formulaire demande avant de perdre la saisie", () => {
    expect(forms.length).toBeGreaterThan(30)
    const lost = forms.filter(([p, s]) => !(name(p) in EXCEPTIONS) && !/useDiscardGuard\(|useUnsavedChanges\(/.test(s)).map(([p]) => name(p))
    expect(lost).toEqual([])
  })
  it("chaque dialogue avec un champ se ferme par la question", () => {
    const direct = Object.entries(files).flatMap(([p, s]) =>
      name(p) in EXCEPTIONS ? [] : s.split("<Dialog ").slice(1).map((x) => x.split("</Dialog>")[0])
        .filter((x) => /<(Input|Textarea)\b|\{input\(/.test(x) && !/^[^>]*onOpenChange=\{(\(o\) => !\w+\.isPending && )?request/.test(x))
        .map((x) => `${name(p)}: ${x.split("\n")[0]}`),
    )
    // The name typed to confirm a deletion, and the search of the history.
    expect(direct).toEqual(["pages/dns/zone-dialogs.tsx: open={open} onOpenChange={(o) => !del.isPending && onOpenChange(o)}>"])
  })
})
