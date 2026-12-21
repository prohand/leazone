import * as React from "react"
import { useNavigate } from "react-router"
import { useMutation, useQuery } from "@tanstack/react-query"
import {
  ArrowLeftRight,
  BookmarkPlus,
  CirclePause,
  DatabaseBackup,
  Download,
  Eraser,
  FlaskConical,
  Forward,
  Globe,
  LogOut,
  Monitor,
  Moon,
  Network,
  Plus,
  Radio,
  RefreshCw,
  ScrollText,
  SearchCheck,
  SlidersHorizontal,
  Sun,
  Tag,
  TextSearch,
  UserRound,
} from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { scopesQuery, secondaryZonesQuery, zonesQuery } from "@/api/queries"
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command"
import { usePermissions } from "@/hooks/use-cluster"
import { useCurrentUser, useLogout } from "@/hooks/use-session"
import { usePauseBlocking } from "@/lib/blocking"
import { useModules } from "@/lib/modules"
import { visibleGroups } from "@/lib/nav"
import { paletteFilter } from "@/lib/search"
import { useTheme } from "@/lib/theme"
import { useDnsLookup } from "./dns-lookup"
import { t } from "@/lib/i18n"

const isMac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform)

function Kbd({ children }: { children: React.ReactNode }) {
  return <kbd className="mr-1 inline-flex h-5 items-center rounded border bg-muted px-1.5 font-mono text-[10px] font-medium">{children}</kbd>
}

type Ctx = { open: boolean; setOpen: (o: boolean) => void }
const CommandPaletteContext = React.createContext<Ctx>({ open: false, setOpen: () => {} })
export const useCommandPalette = () => React.useContext(CommandPaletteContext)

export function CommandPaletteProvider({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = React.useState(false)

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() === "k" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault()
        setOpen((o) => !o)
      }
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [])

  return (
    <CommandPaletteContext.Provider value={{ open, setOpen }}>
      {children}
      <CommandPalette open={open} setOpen={setOpen} />
    </CommandPaletteContext.Provider>
  )
}

function CommandPalette({ open, setOpen }: Ctx) {
  const navigate = useNavigate()
  const user = useCurrentUser()
  const logout = useLogout()
  const { setTheme } = useTheme()
  const modules = useModules()
  const groups = visibleGroups(user?.role, modules)
  const pause = usePauseBlocking()
  const { openLookup } = useDnsLookup()
  // Role AND node writability: config actions disappear on a cluster secondary.
  const { can, allowed, view: cluster } = usePermissions()
  // Zones are listed for quick jumps; fetched only while the palette is open.
  const zones = useQuery({ ...zonesQuery, enabled: open, staleTime: 30_000 })
  const copies = useQuery({ ...secondaryZonesQuery, enabled: open, staleTime: 30_000, refetchInterval: false })
  const scopes = useQuery({ ...scopesQuery, enabled: open, staleTime: 30_000, refetchInterval: false })
  const flush = useMutation({
    mutationFn: () => api.post("/dns/cache/flush", { body: {} }),
    onSuccess: (r) => {
      const n = r?.removed ?? 0
      toast.success(t(n > 1 ? "Cache DNS vidé : {n} entrées supprimées." : "Cache DNS vidé : {n} entrée supprimée.", { n }))
    },
  })

  // Set when an action opens another dialog: the palette must not give the
  // focus back to the page when it closes, or it would steal it from that dialog.
  const keepFocus = React.useRef(false)
  const run = (fn: () => void, opensDialog = false) => {
    keepFocus.current = opensDialog
    setOpen(false)
    fn()
  }

  return (
    <CommandDialog
      open={open}
      onOpenChange={setOpen}
      filter={paletteFilter}
      onCloseAutoFocus={(e) => {
        if (keepFocus.current) e.preventDefault()
        keepFocus.current = false
      }}
    >
      <CommandInput placeholder={t("Chercher une page ou une action…")} />
      <CommandList>
        <CommandEmpty>{t("Aucun résultat.")}</CommandEmpty>
        {groups.map((g) => (
          <CommandGroup key={g.label} heading={g.label}>
            {g.items.map((item) => (
              <CommandItem
                key={item.path}
                value={item.title}
                keywords={[g.label, ...(item.keywords ?? [])]}
                onSelect={() => run(() => navigate(item.path))}
              >
                <item.icon /> {item.title}
              </CommandItem>
            ))}
          </CommandGroup>
        ))}
        {(zones.data?.items ?? []).length + (copies.data?.items ?? []).length > 0 && (
          <CommandGroup heading={t("Zones DNS")}>
            {(zones.data?.items ?? []).map((z) => (
              <CommandItem
                key={z.id}
                value={`Zone ${z.name}`}
                keywords={["zone", "dns", "enregistrements", "records"]}
                onSelect={() => run(() => navigate(`/dns/zones/${encodeURIComponent(z.id ?? "")}`))}
              >
                <Globe /> {z.name}
              </CommandItem>
            ))}
            {(copies.data?.items ?? []).map((z) => (
              <CommandItem
                key={z.id}
                value={`Zone ${z.name}`}
                keywords={["zone", "dns", "secondaire", "enregistrements", "secondary", "records"]}
                onSelect={() => run(() => navigate(`/dns/zones/secondary/${encodeURIComponent(z.id ?? "")}`))}
              >
                <Globe /> {z.name}
              </CommandItem>
            ))}
          </CommandGroup>
        )}
        {(scopes.data?.items ?? []).length > 0 && (
          <CommandGroup heading={t("Étendues DHCP")}>
            {(scopes.data?.items ?? []).map((sc) => (
              <CommandItem
                key={sc.id}
                value={`Étendue ${sc.name}`}
                keywords={["dhcp", "baux", "leases", "scope", sc.network ?? "", sc.vlanId != null ? `vlan ${sc.vlanId}` : ""]}
                onSelect={() => run(() => navigate(`/dhcp/leases?scope=${encodeURIComponent(sc.id ?? "")}`))}
              >
                <Network /> {sc.name}
                <span className="ml-auto font-mono text-xs text-muted-foreground">{sc.network}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}
        <CommandSeparator />
        <CommandGroup heading={t("Actions DHCP")}>
          <CommandItem
            value={t("Rechercher un bail")}
            keywords={["lease", "client", "IP", "MAC", "trouver", "appareil", "find", "device"]}
            onSelect={() => run(() => navigate("/dhcp/leases?search=1"), true)}
          >
            <TextSearch /> {t("Rechercher un bail")}
          </CommandItem>
          {can("config.write") && (
            <CommandItem value={t("Nouvelle étendue")} keywords={["créer", "ajouter", "scope", "plage", "dhcp", "create", "add", "range"]} onSelect={() => run(() => navigate("/dhcp/scopes?new=1"), true)}>
              <Plus /> {t("Nouvelle étendue")}
            </CommandItem>
          )}
          {can("leases.write") && (
            <CommandItem
              value={t("Nouvelle réservation")}
              keywords={["créer", "ajouter", "IP fixe", "MAC", "dhcp", "create", "add", "static"]}
              onSelect={() => run(() => navigate("/dhcp/reservations?new=1"), true)}
            >
              <BookmarkPlus /> {t("Nouvelle réservation")}
            </CommandItem>
          )}
          {can("config.write") && (
            <CommandItem value={t("Nommer un VLAN")} keywords={["vlan", "nom", "étiquette", "label", "name"]} onSelect={() => run(() => navigate("/vlans?new=1"), true)}>
              <Tag /> {t("Nommer un VLAN")}
            </CommandItem>
          )}
          {can("admin") && (
            <CommandItem
              value={t("Importer depuis Technitium")}
              keywords={["import", "migration", "technitium", "zones", "redirecteurs"]}
              onSelect={() => run(() => navigate("/settings?tab=import"))}
            >
              <Download /> {t("Importer depuis Technitium")}
            </CommandItem>
          )}
        </CommandGroup>
        <CommandSeparator />
        <CommandGroup heading={t("Actions DNS")}>
          <CommandItem
            value={t("Tester une résolution DNS")}
            keywords={["lookup", "dig", "nslookup", "résoudre", "nom", "resolve"]}
            onSelect={() => run(() => openLookup(), true)}
          >
            <SearchCheck /> {t("Tester une résolution DNS")}
          </CommandItem>
          {can("config.write") && (
            <CommandItem value={t("Nouvelle zone DNS")} keywords={["créer", "ajouter", "domaine", "create", "add", "domain"]} onSelect={() => run(() => navigate("/dns/zones?new=1"), true)}>
              <Plus /> {t("Nouvelle zone DNS")}
            </CommandItem>
          )}
          {can("config.write") && (
            <CommandItem
              value={t("Ajouter un redirecteur")}
              keywords={["forwarder", "DoH", "DoT", "nouveau", "new"]}
              onSelect={() => run(() => navigate("/dns/forwarders?new=1"), true)}
            >
              <Forward /> {t("Ajouter un redirecteur")}
            </CommandItem>
          )}
          {can("cache.flush") && (
            <CommandItem value={t("Vider le cache DNS")} keywords={["flush", "effacer", "clear"]} onSelect={() => run(() => flush.mutate())}>
              <Eraser /> {t("Vider le cache DNS")}
            </CommandItem>
          )}
          {allowed("admin") && (
            <CommandItem
              value={t("Paramètres DNS")}
              keywords={["cache", "TTL", "récursion", "écoute", "recursion", "listen"]}
              onSelect={() => run(() => navigate("/settings?tab=dns"))}
            >
              <SlidersHorizontal /> {t("Paramètres DNS")}
            </CommandItem>
          )}
        </CommandGroup>
        {modules.blocking && (
          <>
            <CommandSeparator />
            <CommandGroup heading={t("Blocage")}>
              {can("config.write") && (
                <CommandItem
                  value={t("Mettre en pause le blocage 5 min")}
                  keywords={["pause", "publicité", "désactiver", "suspendre", "ads", "disable"]}
                  onSelect={() => run(() => pause.mutate(5))}
                >
                  <CirclePause /> {t("Mettre en pause le blocage 5 min")}
                </CommandItem>
              )}
              <CommandItem
                value={t("Tester un domaine")}
                keywords={["blocage", "bloqué", "vérifier", "publicité", "pourquoi", "blocked", "check", "why"]}
                onSelect={() => run(() => navigate("/blocking?test=1"), true)}
              >
                <FlaskConical /> {t("Tester un domaine")}
              </CommandItem>
            </CommandGroup>
          </>
        )}
        <CommandSeparator />
        <CommandGroup heading={t("Journaux")}>
          <CommandItem value={t("Journaux DNS")} keywords={["logs", "requêtes", "historique", "query log", "queries"]} onSelect={() => run(() => navigate("/logs?tab=dns"))}>
            <ScrollText /> {t("Journaux DNS")}
          </CommandItem>
          <CommandItem value={t("Journaux DHCP")} keywords={["logs", "baux", "événements", "ack", "nak", "leases", "events"]} onSelect={() => run(() => navigate("/logs?tab=dhcp"))}>
            <ScrollText /> {t("Journaux DHCP")}
          </CommandItem>
          <CommandItem
            value={t("Suivre les requêtes en direct")}
            keywords={["live", "temps réel", "logs", "dns", "journaux"]}
            onSelect={() => run(() => navigate("/logs?tab=dns&live=1"))}
          >
            <Radio /> {t("Suivre les requêtes en direct")}
          </CommandItem>
        </CommandGroup>
        {allowed("admin") && (
          <>
            <CommandSeparator />
            <CommandGroup heading={t("Sauvegarde")}>
              <CommandItem
                value={t("Télécharger une sauvegarde")}
                keywords={["backup", "export", "configuration", "yaml", "restaurer", "restore"]}
                onSelect={() => run(() => navigate("/settings?tab=backup&download=1"), true)}
              >
                <DatabaseBackup /> {t("Télécharger une sauvegarde")}
              </CommandItem>
            </CommandGroup>
          </>
        )}
        {cluster?.enabled && user?.role === "admin" && (
          <>
            <CommandSeparator />
            <CommandGroup heading={t("Haute disponibilité")}>
              <CommandItem
                value={t("Forcer la resynchro")}
                keywords={["cluster", "HA", "synchro", "resync", "copier", "copy"]}
                onSelect={() => run(() => navigate("/cluster", { state: { confirm: "resync" } }), true)}
              >
                <RefreshCw /> {t("Forcer la resynchro")}
              </CommandItem>
              {cluster.role === "primary" && (
                <CommandItem
                  value={t("Rebasculer")}
                  keywords={["cluster", "HA", "failback", "bascule", "primaire", "primary"]}
                  onSelect={() => run(() => navigate("/cluster", { state: { confirm: "failback" } }), true)}
                >
                  <ArrowLeftRight /> {t("Rebasculer vers l'autre nœud")}
                </CommandItem>
              )}
            </CommandGroup>
          </>
        )}
        <CommandSeparator />
        <CommandGroup heading={t("Actions")}>
          <CommandItem value={t("Mon compte")} keywords={["profil", "passkey", "mot de passe", "jeton", "profile", "password", "token"]} onSelect={() => run(() => navigate("/account"))}>
            <UserRound /> {t("Mon compte")}
          </CommandItem>
          <CommandItem value={t("Thème clair")} keywords={["changer de thème", "light"]} onSelect={() => run(() => setTheme("light"))}>
            <Sun /> {t("Changer de thème : clair")}
          </CommandItem>
          <CommandItem value={t("Thème sombre")} keywords={["changer de thème", "dark"]} onSelect={() => run(() => setTheme("dark"))}>
            <Moon /> {t("Changer de thème : sombre")}
          </CommandItem>
          <CommandItem value={t("Thème système")} keywords={["changer de thème", "auto"]} onSelect={() => run(() => setTheme("system"))}>
            <Monitor /> {t("Changer de thème : système")}
          </CommandItem>
          <CommandItem value={t("Se déconnecter")} keywords={["logout", "quitter", "sign out"]} onSelect={() => run(() => void logout())}>
            <LogOut /> {t("Se déconnecter")}
          </CommandItem>
        </CommandGroup>
      </CommandList>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t px-3 py-2 text-xs text-muted-foreground" data-testid="shortcuts-help">
        <span>
          <Kbd>/</Kbd> {t("chercher dans le tableau de la page")}
        </span>
        <span>
          <Kbd>n</Kbd> {t("nouvel élément (zone, réservation…)")}
        </span>
        <span>
          <Kbd>{isMac ? "⌘" : "Ctrl"} K</Kbd> {t("cette fenêtre")}
        </span>
      </div>
    </CommandDialog>
  )
}
