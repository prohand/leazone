import type { SecondaryState, SecondaryZone } from "@/api/types"
import { Badge } from "@/components/ui/badge"
import { t } from "@/lib/i18n"

const states: Record<SecondaryState, { label: string; help: string; className: string }> = {
  ok: { label: t("à jour"), help: t("La copie est à jour."), className: "border-success/40 text-success" },
  late: {
    label: t("primaire injoignable"),
    help: t("La dernière vérification a échoué : la copie déjà faite est encore servie."),
    className: "border-warning/50 text-warning",
  },
  empty: {
    label: t("pas encore copiée"),
    help: t("Les noms de cette zone ne répondent pas tant qu'elle n'a pas été copiée."),
    className: "border-warning/50 text-warning",
  },
  expired: {
    label: t("expirée"),
    help: t("Aucun primaire n'a confirmé la copie depuis trop longtemps : elle n'est plus servie."),
    className: "border-destructive/50 text-destructive",
  },
}

/** State of the copy of a secondary zone on this node. */
export function SecondaryStateBadge({ status }: { status?: SecondaryZone["status"] }) {
  const s = states[status?.state ?? "empty"]
  return (
    <Badge variant="outline" className={s.className} title={s.help} data-testid="secondary-state">
      {s.label}
    </Badge>
  )
}

export const secondaryHelp = (s?: SecondaryState) => states[s ?? "empty"].help
