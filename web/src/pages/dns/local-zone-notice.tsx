import * as React from "react"
import { useQuery } from "@tanstack/react-query"
import { TriangleAlert } from "lucide-react"
import { recordsQuery, secondaryRecordsQuery, secondaryZonesQuery, zonesQuery } from "@/api/queries"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { delegatedIn, localZoneOf, relativeName } from "@/lib/dns"
import { t } from "@/lib/i18n"

export function DnsWarning({ children }: { children: React.ReactNode }) {
  return (
    <Alert className="border-warning/50" data-testid="local-zone-notice">
      <TriangleAlert className="text-warning" />
      <AlertDescription className="text-foreground">{children}</AlertDescription>
    </Alert>
  )
}

/**
 * Warns that a conditional forwarder is not used because a local zone answers
 * for its domain. Shows nothing until the zone and its NS records are known.
 */
export function LocalZoneNotice({ domain }: { domain: string }) {
  const zones = useQuery(zonesQuery)
  const copies = useQuery(secondaryZonesQuery)
  const zone = localZoneOf(domain, [
    ...(zones.data?.items ?? []).map((z) => ({ id: z.id ?? "", name: z.name ?? "", copy: false })),
    ...(copies.data?.items ?? []).map((z) => ({ id: z.id ?? "", name: z.name ?? "", copy: true })),
  ])
  const name = relativeName(domain, zone?.name ?? "")
  const records = useQuery({ ...recordsQuery(zone?.id ?? ""), enabled: !!zone && !zone.copy && name !== "@" })
  // The label just below the zone is in the name of every NS record looked for.
  const copied = useQuery({
    ...secondaryRecordsQuery(zone?.id ?? "", `${name.split(".").pop()}.${zone?.name}`),
    enabled: !!zone?.copy && name !== "@",
    placeholderData: undefined,
  })
  if (!zone) return null
  if (name === "@")
    return (
      <DnsWarning>
        {t("Redirecteur non utilisé : {zone} est aussi une zone locale, et c'est elle qui répond. Supprimez l'un des deux.", { zone: zone.name })}
      </DnsWarning>
    )
  const list: { type?: string; fqdn?: string }[] | undefined = zone.copy ? copied.data?.items : records.data?.items
  const ns = list?.filter((r) => r.type === "NS").map((r) => r.fqdn ?? "")
  if (!ns || delegatedIn(domain, zone.name, ns)) return null
  return (
    <DnsWarning>
      {zone.copy
        ? t("Redirecteur non utilisé : la zone secondaire {zone} répond pour ce domaine. Pour l'utiliser, ajoutez un enregistrement NS au nom « {name} » sur le serveur primaire de cette zone.", { zone: zone.name, name })
        : t("Redirecteur non utilisé : la zone locale {zone} répond pour ce domaine. Pour l'utiliser, ajoutez dans cette zone un enregistrement NS au nom « {name} », avec le nom de l'autre serveur DNS.", { zone: zone.name, name })}
    </DnsWarning>
  )
}
