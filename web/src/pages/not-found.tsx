import { Link } from "react-router"
import { Compass } from "lucide-react"
import { EmptyState } from "@/components/empty-state"
import { Button } from "@/components/ui/button"
import { t } from "@/lib/i18n"

export default function NotFoundPage() {
  return (
    <EmptyState
      icon={Compass}
      title={t("Page introuvable")}
      description={t("Cette adresse n'existe pas.")}
      action={
        <Button asChild variant="outline">
          <Link to="/">{t("Retour au tableau de bord")}</Link>
        </Button>
      }
    />
  )
}
