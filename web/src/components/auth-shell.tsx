import type * as React from "react"
import { useQuery } from "@tanstack/react-query"
import { ShieldAlert, X } from "lucide-react"
import { Link } from "react-router"
import { systemInfoQuery } from "@/api/queries"
import { Button } from "@/components/ui/button"
import { useDismissed } from "@/hooks/use-dismissed"
import { Logo, LogoMark } from "./logo"
import { ThemeToggle } from "./theme-toggle"
import { t } from "@/lib/i18n"
import { LanguageToggle } from "./language-toggle"

const BANNER_KEY = "leazone.selfSigned"

/** Self-signed certificate: thin bar, folded into a button of the top bar (SelfSignedButton) when `foldable`. */
export function SelfSignedBanner({ foldable = false }: { foldable?: boolean }) {
  const { data } = useQuery(systemInfoQuery)
  const [folded, fold] = useDismissed(BANNER_KEY)
  if (!data?.selfSignedCertificate || (foldable && folded)) return null
  return (
    <div role="status" className="flex items-center gap-2 border-b border-warning/30 bg-warning/10 px-4 py-1.5 text-xs text-warning" data-testid="self-signed">
      <ShieldAlert className="size-4 shrink-0" />
      <p className="min-w-0 flex-1">
        <span className="font-medium">{t("Certificat auto-signé")}</span>
        <span className="hidden sm:inline"> {t(": à remplacer avant la mise en production. Les passkeys ne fonctionneront pas.")}</span>
        {foldable && (
          <Link to="/settings?tab=https" className="ml-2 font-medium underline underline-offset-2">
            {t("Remplacer")}
          </Link>
        )}
      </p>
      {foldable && (
        <Button variant="ghost" size="icon-sm" className="-my-1 size-7" onClick={fold} aria-label={t("Replier")} title={t("Replier")}>
          <X />
        </Button>
      )}
    </div>
  )
}

/** What is left of the banner once folded: a button that unfolds it. */
export function SelfSignedButton() {
  const { data } = useQuery(systemInfoQuery)
  const [folded, , unfold] = useDismissed(BANNER_KEY)
  if (!data?.selfSignedCertificate || !folded) return null
  return (
    <Button variant="ghost" size="icon-sm" className="text-warning" onClick={unfold} aria-label={t("Certificat auto-signé")} title={t("Certificat auto-signé")}>
      <ShieldAlert />
    </Button>
  )
}

/** Centered layout for login / MFA / enrollment pages (outside the app layout). */
export function AuthShell({ children, wide = false }: { children: React.ReactNode; wide?: boolean }) {
  const { data } = useQuery(systemInfoQuery)
  return (
    <div className="flex min-h-svh flex-col">
      <SelfSignedBanner />
      <div className="flex flex-1">
        {/* Same colour as the menu of the application, with the mark drawn large and cropped. */}
        <div className="relative hidden w-2/5 max-w-xl shrink-0 overflow-hidden border-r border-sidebar-border bg-sidebar p-10 text-sidebar-accent-foreground lg:block">
          <Logo className="text-2xl [&_svg]:size-9" />
          <LogoMark className="absolute -right-24 -bottom-24 size-[34rem] text-sidebar-accent" />
        </div>
        <div className="flex min-w-0 flex-1 flex-col">
          <div className="flex justify-end gap-1 p-3">
            <LanguageToggle />
            <ThemeToggle />
          </div>
          <main className="flex flex-1 flex-col items-center px-4 pt-4 pb-12 sm:pt-12 lg:justify-center lg:pt-4">
            <Logo className="mb-8 text-xl lg:hidden [&_svg]:size-8" />
            <div className={wide ? "w-full max-w-2xl" : "w-full max-w-sm"}>{children}</div>
          </main>
          <footer className="pb-6 text-center text-xs text-muted-foreground">
            {data?.product || "Leazone"} {data?.version && `v${data.version}`}
          </footer>
        </div>
      </div>
    </div>
  )
}
