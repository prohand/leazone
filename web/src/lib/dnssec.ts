import { useQuery } from "@tanstack/react-query"
import { dnssecZonesQuery } from "@/api/queries"
import type { DnssecKeyState } from "@/api/types"
import { t } from "./i18n"
import { useModules } from "./modules"

export function algorithmLabel(a?: number): string {
  if (a === 13) return "ECDSA P-256"
  if (a === 14) return "ECDSA P-384"
  if (a === 15) return "Ed25519"
  return a ? t("algorithme {n}", { n: a }) : "—"
}

/** NIST deprecated the curves under 384 bits at the end of 2026. */
export const isOldAlgorithm = (a?: number) => a === 13 || a === 15

/** Algorithm of a DS record in text form: "name. 3600 IN DS tag algorithm digestType digest". */
export function dsAlgorithm(ds: string): number | undefined {
  const m = /\sDS\s+\d+\s+(\d+)\s/.exec(ds)
  return m ? Number(m[1]) : undefined
}

export const nsecLabel = { nsec: "NSEC", nsec3: "NSEC3" } as const

export const keyStateLabel: Record<DnssecKeyState, string> = {
  published: t("publiée"),
  active: t("active"),
  retired: t("retirée"),
  "ds-pending": t("DS en attente"),
  signing: t("signe, non publiée"),
}

export const keyStateClass: Record<DnssecKeyState, string> = {
  published: "border-brand/40 text-brand",
  active: "border-success/40 text-success",
  retired: "text-muted-foreground",
  "ds-pending": "border-warning/50 text-warning",
  signing: "border-brand/40 text-brand",
}

/** DNSSEC state of a DNS zone (for a badge), only when the module is on. */
export function useZoneDnssec(zoneId: string) {
  const { dnssec } = useModules()
  const q = useQuery({ ...dnssecZonesQuery, enabled: dnssec && !!zoneId, staleTime: 30_000 })
  return dnssec ? q.data?.items?.find((z) => z.zoneId === zoneId) : undefined
}
