import { useQuery } from "@tanstack/react-query"
import { Link } from "react-router"
import { tsigKeysQuery } from "@/api/queries"
import { t } from "@/lib/i18n"

/** TSIG keys made for zone transfers (administrators only). */
export function useTransferKeys(enabled: boolean) {
  const keys = useQuery({ ...tsigKeysQuery, enabled })
  return { ...keys, items: (keys.data?.items ?? []).filter((k) => k.usage === "transfer") }
}

/** Where to create a key. */
export function TransferKeyHint() {
  return (
    <>
      {t("Une clé de transfert se crée dans")}{" "}
      <Link to="/settings?tab=dns" className="underline underline-offset-4 hover:no-underline">
        {t("Paramètres > DNS")}
      </Link>
      .
    </>
  )
}
