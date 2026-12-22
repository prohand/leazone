import * as React from "react"
import { Search } from "lucide-react"
import { useSearchParams } from "react-router"
import { PageHeader } from "@/components/page-header"
import { WriteGuard } from "@/components/read-only"
import { BlockSpinner } from "@/components/spinner"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectGroup, SelectItem, SelectLabel, SelectTrigger, SelectValue } from "@/components/ui/select"
import { t } from "@/lib/i18n"
import { cn } from "@/lib/utils"
import { GeneralTab } from "./general-tab"
import { type SettingHit, searchSettings, settingSections } from "./sections"

// Loaded when opened; the first section comes with the page.
const BackupTab = React.lazy(() => import("./backup-tab").then((m) => ({ default: m.BackupTab })))
const DnsTab = React.lazy(() => import("./dns-tab").then((m) => ({ default: m.DnsTab })))
const HttpsTab = React.lazy(() => import("./https-tab").then((m) => ({ default: m.HttpsTab })))
const ImportTab = React.lazy(() => import("./import-tab").then((m) => ({ default: m.ImportTab })))
const ModulesTab = React.lazy(() => import("./modules-tab").then((m) => ({ default: m.ModulesTab })))
const NotificationsTab = React.lazy(() => import("./notifications-tab").then((m) => ({ default: m.NotificationsTab })))
const SecurityTab = React.lazy(() => import("./security-tab").then((m) => ({ default: m.SecurityTab })))
const SsoCard = React.lazy(() => import("./sso-card").then((m) => ({ default: m.SsoCard })))

const content: Record<string, React.ReactNode> = {
  // Not guarded as a whole: the settings of this node work on every node.
  general: <GeneralTab />,
  security: <WriteGuard block><SecurityTab /></WriteGuard>,
  sso: <WriteGuard block><SsoCard /></WriteGuard>,
  https: <WriteGuard block><HttpsTab /></WriteGuard>,
  dns: <DnsTab />,
  modules: <WriteGuard block><ModulesTab /></WriteGuard>,
  notifications: <WriteGuard block><NotificationsTab /></WriteGuard>,
  import: <WriteGuard block><ImportTab /></WriteGuard>,
  // Not guarded as a whole: a backup works on every node, only the restore needs the primary.
  backup: <BackupTab />,
}

const groups = [...new Set(settingSections.map((s) => s.group))]

/** Shows a field or card found by the search, once its section is loaded. */
function useReveal() {
  const timer = React.useRef<number | undefined>(undefined)
  React.useEffect(() => () => window.clearTimeout(timer.current), [])
  return React.useCallback((target: string) => {
    window.clearTimeout(timer.current)
    const until = Date.now() + 5000
    const look = () => {
      const el = document.getElementById(target) ?? document.querySelector<HTMLElement>(`[data-testid="${target}"]`)
      if (!el) {
        if (Date.now() < until) timer.current = window.setTimeout(look, 100)
        return
      }
      const box = el.closest<HTMLElement>("[data-slot=card]") === el ? el : (el.closest<HTMLElement>("[data-field]") ?? el)
      box.scrollIntoView({ block: "center", behavior: "smooth" })
      if (/^(INPUT|TEXTAREA|BUTTON)$/.test(el.tagName)) el.focus({ preventScroll: true })
      box.classList.add("setting-found")
      window.setTimeout(() => box.classList.remove("setting-found"), 2000)
    }
    look()
  }, [])
}

export default function SettingsPage() {
  const [params, setParams] = useSearchParams()
  const asked = params.get("tab") ?? ""
  const tab = Object.hasOwn(content, asked) ? asked : "general"
  const [q, setQ] = React.useState("")
  const hits = searchSettings(q)
  const reveal = useReveal()
  const open = (id: string) => setParams({ tab: id }, { replace: true })
  const go = ({ section, entry }: SettingHit) => {
    if (section.id !== tab) open(section.id)
    setQ("")
    reveal(entry.target)
  }
  return (
    <>
      <PageHeader title={t("Paramètres")} description={t("Réglages du serveur. Réservé aux administrateurs.")} />
      <div className="grid gap-4 lg:grid-cols-[14rem_minmax(0,1fr)] lg:gap-8">
        <div className="flex flex-col gap-3 sm:flex-row lg:sticky lg:top-20 lg:max-h-[calc(100svh-6rem)] lg:flex-col lg:self-start lg:overflow-y-auto lg:p-1">
          <div className="relative sm:flex-1 lg:flex-none">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              type="search"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && hits[0]) go(hits[0])
                if (e.key === "Escape") setQ("")
              }}
              placeholder={t("Rechercher un réglage…")}
              aria-label={t("Rechercher un réglage")}
              className="pl-8"
              data-table-search=""
            />
          </div>
          {!q.trim() && (
            <>
              <Select value={tab} onValueChange={open}>
                <SelectTrigger className="w-full sm:w-56 lg:hidden" aria-label={t("Rubrique")} data-testid="settings-select">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {groups.map((g) => (
                    <SelectGroup key={g}>
                      <SelectLabel>{g}</SelectLabel>
                      {settingSections
                        .filter((s) => s.group === g)
                        .map((s) => (
                          <SelectItem key={s.id} value={s.id}>
                            {s.label}
                          </SelectItem>
                        ))}
                    </SelectGroup>
                  ))}
                </SelectContent>
              </Select>
              <nav aria-label={t("Paramètres")} className="hidden space-y-4 lg:block" data-testid="settings-nav">
                {groups.map((g) => (
                  <div key={g}>
                    <p className="px-2 pb-1 text-xs font-medium text-muted-foreground">{g}</p>
                    {settingSections
                      .filter((s) => s.group === g)
                      .map((s) => (
                        <button
                          key={s.id}
                          type="button"
                          onClick={() => open(s.id)}
                          aria-current={s.id === tab ? "page" : undefined}
                          className={cn(
                            "flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm transition-colors hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none",
                            s.id === tab && "bg-muted font-medium",
                          )}
                        >
                          <s.icon className="size-4 text-muted-foreground" /> {s.label}
                        </button>
                      ))}
                  </div>
                ))}
              </nav>
            </>
          )}
        </div>
        <div className="min-w-0">
          {q.trim() && (
            <div className="mb-4 rounded-lg border" data-testid="settings-results">
              {hits.length === 0 ? (
                <p className="p-4 text-sm text-muted-foreground">{t("Aucun réglage trouvé.")}</p>
              ) : (
                <ul className="divide-y">
                  {hits.map((h) => (
                    <li key={h.section.id + h.entry.target + h.entry.label}>
                      <button
                        type="button"
                        onClick={() => go(h)}
                        className="flex w-full items-center gap-3 px-4 py-2.5 text-left text-sm hover:bg-muted/50 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
                      >
                        <h.section.icon className="size-4 shrink-0 text-muted-foreground" />
                        <span className="flex-1">{h.entry.label}</span>
                        <span className="text-xs text-muted-foreground">{h.section.label}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
          {/* The form behind the results stays mounted: what was typed is kept. */}
          <div className={cn(q.trim() && "hidden")}>
            {/* Same spinner as a section that loads its values. */}
            <React.Suspense fallback={<BlockSpinner />}>{content[tab]}</React.Suspense>
          </div>
        </div>
      </div>
    </>
  )
}
