import * as React from "react"
import { Outlet, useLocation } from "react-router"
import { Search } from "lucide-react"
import { Button } from "@/components/ui/button"
import { SidebarInset, SidebarProvider, SidebarTrigger } from "@/components/ui/sidebar"
import { findNavItem } from "@/lib/nav"
import { useTitleOverride } from "@/lib/page-title"
import { cn } from "@/lib/utils"
import { AppSidebar } from "./app-sidebar"
import { SelfSignedBanner, SelfSignedButton } from "./auth-shell"
import { CommandPaletteProvider, useCommandPalette } from "./command-palette"
import { DnsLookupProvider } from "./dns-lookup"
import { OfflineBanner } from "./offline-banner"
import { ReadOnlyBanner } from "./read-only"
import { BlockSpinner } from "./spinner"
import { ThemeToggle } from "./theme-toggle"
import { UnsavedChangesHost } from "./unsaved-changes"
import { t } from "@/lib/i18n"

const isMac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform)

/** Title of the current page, from the navigation. */
function usePageTitle(): string | undefined {
  const { pathname } = useLocation()
  if (pathname === "/account") return t("Mon compte")
  if (pathname.startsWith("/clients/")) return t("Fiche client")
  return findNavItem(pathname)?.title
}

const TOPBAR_HEIGHT = 56

/** True once the title of the page has scrolled under the top bar: the bar then shows it instead. */
function useTitleHidden(): boolean {
  const { pathname } = useLocation()
  const [hidden, setHidden] = React.useState(false)
  React.useEffect(() => {
    const update = () => {
      const h1 = document.querySelector("main h1")
      setHidden(!!h1 && h1.getBoundingClientRect().bottom < TOPBAR_HEIGHT)
    }
    update()
    window.addEventListener("scroll", update, { passive: true })
    return () => window.removeEventListener("scroll", update)
  }, [pathname])
  return hidden
}

function TopBar() {
  const { setOpen } = useCommandPalette()
  const title = usePageTitle()
  const showTitle = useTitleHidden()
  return (
    <header className="sticky top-0 z-10 flex h-14 shrink-0 items-center gap-2 border-b bg-background/80 px-4 backdrop-blur supports-[backdrop-filter]:bg-background/60">
      <SidebarTrigger className="-ml-1" />
      <span
        className={cn("truncate text-sm font-semibold transition-opacity motion-reduce:transition-none", !showTitle && "opacity-0")}
        aria-hidden
      >
        {title}
      </span>
      <div className="ml-auto flex items-center gap-1">
        <Button
          variant="outline"
          className="h-8 w-9 justify-start gap-2 px-2 text-muted-foreground sm:w-56 sm:px-3"
          onClick={() => setOpen(true)}
          aria-label={t("Rechercher")}
        >
          <Search className="size-4" />
          <span className="hidden flex-1 text-left text-sm font-normal sm:inline">{t("Rechercher…")}</span>
          <kbd className="pointer-events-none hidden h-5 items-center gap-0.5 rounded border bg-muted px-1.5 font-mono text-[10px] font-medium sm:inline-flex">
            {isMac ? "⌘" : "Ctrl"} K
          </kbd>
        </Button>
        <SelfSignedButton />
        <ThemeToggle />
      </div>
    </header>
  )
}

// Something open on top of the page (dialog, menu, list of a select): shortcuts and focus moves wait.
const overlayOpen = () =>
  !!document.querySelector(
    '[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"], [role="menu"][data-state="open"], [role="listbox"]',
  )

function isTyping(target: EventTarget | null) {
  const el = target instanceof HTMLElement ? target : null
  return !!el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName) || !!el.closest("[role=combobox]"))
}

/**
 * Page shortcuts: "/" puts the cursor in the search box of the page's table,
 * "n" opens its "new" dialog (button marked data-shortcut="new"). Never while
 * typing or while a dialog or menu is open.
 */
function usePageShortcuts() {
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey || e.repeat) return
      if (e.key !== "/" && e.key !== "n") return
      if (isTyping(e.target) || overlayOpen()) return
      if (e.key === "/") {
        const input = document.querySelector<HTMLInputElement>("main [data-table-search]")
        if (!input || input.disabled) return
        e.preventDefault()
        input.focus()
        input.select()
      } else {
        const button = document.querySelector<HTMLButtonElement>('main [data-shortcut="new"]')
        if (!button || button.disabled) return
        e.preventDefault()
        button.click()
      }
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [])
}

export function AppLayout() {
  const { pathname } = useLocation()
  const pageTitle = usePageTitle()
  // A page can name its content ("LAN · carte").
  const tabTitle = useTitleOverride() ?? pageTitle
  const mainRef = React.useRef<HTMLElement>(null)
  usePageShortcuts()

  // Browser tab title: "Baux · Leazone".
  React.useEffect(() => {
    document.title = tabTitle ? `${tabTitle} · Leazone` : "Leazone"
  }, [tabTitle])
  React.useEffect(() => () => void (document.title = "Leazone"), [])

  // New page: the focus goes to its content (screen readers start there),
  // unless the page already put it somewhere (search box, dialog).
  const firstPage = React.useRef(true)
  React.useEffect(() => {
    if (firstPage.current) {
      firstPage.current = false
      return
    }
    const main = mainRef.current
    if (main && !main.contains(document.activeElement) && !overlayOpen()) main.focus({ preventScroll: true })
  }, [pathname])

  return (
    <DnsLookupProvider>
      <CommandPaletteProvider>
        <SidebarProvider>
          <a
            href="#main"
            onClick={(e) => {
              e.preventDefault()
              mainRef.current?.focus()
            }}
            className="sr-only rounded-md bg-background px-3 py-2 text-sm font-medium shadow-md ring-2 ring-ring focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50"
          >
            {t("Aller au contenu")}
          </a>
          <AppSidebar />
          <SidebarInset className="min-w-0">
            <OfflineBanner />
            <SelfSignedBanner foldable />
            <ReadOnlyBanner />
            <TopBar />
            <main
              id="main"
              ref={mainRef}
              tabIndex={-1}
              className="w-full flex-1 px-4 py-6 outline-none sm:px-6 lg:py-8"
            >
              <React.Suspense fallback={<BlockSpinner />}>
                <Outlet />
              </React.Suspense>
            </main>
          </SidebarInset>
        </SidebarProvider>
        <UnsavedChangesHost />
      </CommandPaletteProvider>
    </DnsLookupProvider>
  )
}
