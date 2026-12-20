import type * as React from "react"
import { Lock } from "lucide-react"
import { EmptyState } from "@/components/empty-state"
import { useCurrentUser } from "@/hooks/use-session"
import { can } from "@/lib/permissions"
import { t } from "@/lib/i18n"

export function RequireAdmin({ children }: { children: React.ReactNode }) {
  const user = useCurrentUser()
  if (!can(user?.role, "admin")) {
    return (
      <EmptyState
        icon={Lock}
        title={t("Accès réservé aux administrateurs")}
        description={t("Votre rôle ne permet pas d'ouvrir cette page.")}
      />
    )
  }
  return <>{children}</>
}
