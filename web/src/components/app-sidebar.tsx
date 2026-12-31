import { NavLink, useLocation, useNavigate } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { ArrowUpCircle, ChevronsUpDown, Languages, LogOut, Monitor, Moon, Sun, UserRound } from "lucide-react"
import { updateQuery } from "@/api/queries"
import type { Role } from "@/api/types"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar"
import { useCurrentUser, useLogout } from "@/hooks/use-session"
import { useModules } from "@/lib/modules"
import { visibleGroups } from "@/lib/nav"
import { roleLabel } from "@/lib/permissions"
import { useTheme, type Theme } from "@/lib/theme"
import { LogoMark } from "./logo"
import { lang, languages, setLang, t, type Lang } from "@/lib/i18n"

function isActive(current: string, path: string) {
  return path === "/" ? current === "/" : current === path || current.startsWith(path + "/")
}

export function AppSidebar() {
  const user = useCurrentUser()
  const location = useLocation()
  const { setOpenMobile, isMobile } = useSidebar()
  const modules = useModules()
  const groups = visibleGroups(user?.role, modules)
  const closeOnMobile = () => isMobile && setOpenMobile(false)

  return (
    <Sidebar collapsible="icon">
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton size="lg" asChild>
              <NavLink to="/" onClick={closeOnMobile}>
                <div className="flex aspect-square size-8 items-center justify-center">
                  <LogoMark className="size-7" />
                </div>
                <span className="text-lg font-bold tracking-tight">Leazone</span>
              </NavLink>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>
      <SidebarContent>
        {groups.map((g) => (
          <SidebarGroup key={g.label}>
            <SidebarGroupLabel>{g.label}</SidebarGroupLabel>
            <SidebarMenu>
              {g.items.map((item) => (
                <SidebarMenuItem key={item.path}>
                  <SidebarMenuButton asChild isActive={isActive(location.pathname, item.path)} tooltip={item.title}>
                    <NavLink to={item.path} onClick={closeOnMobile}>
                      <item.icon />
                      <span>{item.title}</span>
                    </NavLink>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarGroup>
        ))}
      </SidebarContent>
      <SidebarFooter>
        {user?.role === "admin" && <UpdateNotice onNavigate={closeOnMobile} />}
        <AccountMenu username={user?.username ?? ""} role={user?.role} onNavigate={closeOnMobile} />
      </SidebarFooter>
    </Sidebar>
  )
}

/** Admins: a new release is published (daily check). */
function UpdateNotice({ onNavigate }: { onNavigate: () => void }) {
  const { data } = useQuery(updateQuery)
  if (!data?.available) return null
  const label = t("Leazone {v} disponible", { v: data.latest })
  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <SidebarMenuButton asChild tooltip={label} className="font-medium text-sidebar-accent-foreground" data-testid="update-notice">
          <NavLink to="/settings?tab=general" onClick={onNavigate}>
            <ArrowUpCircle />
            <span>{label}</span>
          </NavLink>
        </SidebarMenuButton>
      </SidebarMenuItem>
    </SidebarMenu>
  )
}

function AccountMenu({ username, role, onNavigate }: { username: string; role?: Role; onNavigate: () => void }) {
  const navigate = useNavigate()
  const logout = useLogout()
  const { theme, setTheme } = useTheme()
  const { isMobile } = useSidebar()
  const initials = username.slice(0, 2).toUpperCase()

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <SidebarMenuButton size="lg" className="data-[state=open]:bg-sidebar-accent">
              <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-sidebar-accent text-xs font-semibold text-sidebar-accent-foreground">
                {initials}
              </div>
              <div className="grid flex-1 text-left text-sm leading-tight">
                <span className="truncate font-medium">{username}</span>
                <span className="truncate text-xs text-sidebar-foreground/70">{role ? roleLabel[role] : ""}</span>
              </div>
              <ChevronsUpDown className="ml-auto size-4" />
            </SidebarMenuButton>
          </DropdownMenuTrigger>
          <DropdownMenuContent side={isMobile ? "top" : "right"} align="end" className="w-56">
            <DropdownMenuLabel className="font-normal">
              <div className="text-sm font-medium">{username}</div>
              <div className="text-xs text-muted-foreground">{role ? roleLabel[role] : ""}</div>
            </DropdownMenuLabel>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              onSelect={() => {
                onNavigate()
                navigate("/account")
              }}
            >
              <UserRound /> {t("Mon compte")}
            </DropdownMenuItem>
            <DropdownMenuSub>
              <DropdownMenuSubTrigger>
                <Sun /> {t("Thème")}
              </DropdownMenuSubTrigger>
              <DropdownMenuSubContent>
                <DropdownMenuRadioGroup value={theme} onValueChange={(v) => setTheme(v as Theme)}>
                  <DropdownMenuRadioItem value="light">
                    <Sun /> {t("Clair")}
                  </DropdownMenuRadioItem>
                  <DropdownMenuRadioItem value="dark">
                    <Moon /> {t("Sombre")}
                  </DropdownMenuRadioItem>
                  <DropdownMenuRadioItem value="system">
                    <Monitor /> {t("Système")}
                  </DropdownMenuRadioItem>
                </DropdownMenuRadioGroup>
              </DropdownMenuSubContent>
            </DropdownMenuSub>
            <DropdownMenuSub>
              <DropdownMenuSubTrigger>
                <Languages /> {t("Langue")}
              </DropdownMenuSubTrigger>
              <DropdownMenuSubContent>
                <DropdownMenuRadioGroup value={lang} onValueChange={(v) => setLang(v as Lang)}>
                  {languages.map((l) => (
                    <DropdownMenuRadioItem key={l.id} value={l.id} lang={l.id}>
                      {l.label}
                    </DropdownMenuRadioItem>
                  ))}
                </DropdownMenuRadioGroup>
              </DropdownMenuSubContent>
            </DropdownMenuSub>
            <DropdownMenuSeparator />
            <DropdownMenuItem onSelect={() => void logout()}>
              <LogOut /> {t("Se déconnecter")}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  )
}
