import { ShieldCheck } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { t } from "@/lib/i18n"

export function SignedBadge({ enabled }: { enabled?: boolean }) {
  return enabled ? (
    <Badge variant="outline" className="border-success/40 text-success">
      <ShieldCheck /> {t("signée")}
    </Badge>
  ) : (
    <Badge variant="outline" className="text-muted-foreground">
      {t("non signée")}
    </Badge>
  )
}

export function DsPendingBadge() {
  return (
    <Badge variant="outline" className="border-warning/50 bg-warning/10 text-warning">
      {t("DS en attente")}
    </Badge>
  )
}
