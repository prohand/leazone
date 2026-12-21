import type * as React from "react"
import { Link, useLocation } from "react-router"
import { PowerOff, RefreshCw, Settings } from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { BlockSpinner } from "@/components/spinner"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { useCurrentUser } from "@/hooks/use-session"
import { useModules, type ModuleName } from "@/lib/modules"
import { findNavItem } from "@/lib/nav"
import { errorMessage } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { can } from "@/lib/permissions"

const moduleLabel: Record<ModuleName, string> = {
  blocking: t("Le blocage des publicités et traqueurs"),
  dnssec: t("La signature DNSSEC des zones"),
}

/**
 * Route guard for pages of an optional module: a direct link to a page whose
 * module is off shows a short card (with a link to turn it on, for admins).
 */
export function RequireModule({ module, children }: { module: ModuleName; children: React.ReactNode }) {
  const modules = useModules()
  const user = useCurrentUser()
  const { pathname } = useLocation()
  if (modules.pending) return <BlockSpinner />
  if (modules[module]) return <>{children}</>
  const item = findNavItem(pathname)
  const isAdmin = can(user?.role, "admin")
  if (modules.error) {
    return (
      <>
        <PageHeader title={item?.title ?? t("Module")} />
        <Card className="max-w-xl">
          <CardHeader>
            <CardTitle>{t("Impossible de lire l'état des modules")}</CardTitle>
            <CardDescription className="text-destructive">{errorMessage(modules.error)}</CardDescription>
          </CardHeader>
          <CardContent>
            <Button variant="outline" onClick={modules.refetch}>
              <RefreshCw /> {t("Réessayer")}
            </Button>
          </CardContent>
        </Card>
      </>
    )
  }
  return (
    <>
      <PageHeader title={item?.title ?? t("Module")} />
      <Card className="max-w-xl" data-testid="module-off">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <PowerOff className="size-4 text-muted-foreground" /> {t("Module désactivé")}
          </CardTitle>
          <CardDescription>
            {moduleLabel[module]} {t("n'est pas activé sur ce serveur.")}{" "}
            {isAdmin ? t("Vous pouvez l'activer sans redémarrage.") : t("Demandez à un administrateur de l'activer.")}
          </CardDescription>
        </CardHeader>
        {isAdmin && (
          <CardContent>
            <Button asChild variant="outline">
              <Link to="/settings?tab=modules">
                <Settings /> {t("Paramètres > Modules")}
              </Link>
            </Button>
          </CardContent>
        )}
      </Card>
    </>
  )
}
