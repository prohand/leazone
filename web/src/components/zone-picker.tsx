import { useQuery } from "@tanstack/react-query"
import { zonesQuery } from "@/api/queries"
import { Checkbox } from "@/components/ui/checkbox"
import { Label } from "@/components/ui/label"
import { LoadError } from "./form-field"
import { BlockSpinner } from "./spinner"
import { t } from "@/lib/i18n"

/**
 * Checkbox list of the DNS zones (ids in `value`). A chosen zone deleted since is
 * listed too: it comes back with the same id when its deletion is undone, and
 * the user may want to remove it.
 */
export function ZonePicker({
  id,
  value,
  onChange,
  invalid,
}: {
  id: string
  value: string[]
  onChange: (ids: string[]) => void
  invalid?: boolean
}) {
  const zones = useQuery(zonesQuery)
  const items = zones.data?.items ?? []
  if (zones.isPending) return <BlockSpinner />
  if (zones.isError && !zones.data) return <LoadError error={zones.error} onRetry={() => void zones.refetch()} retrying={zones.isFetching} />
  const gone = value.filter((v) => !items.some((z) => z.id === v))
  if (items.length === 0 && gone.length === 0) return <p className="text-sm text-muted-foreground">{t("Aucune zone DNS. Créez d'abord une zone.")}</p>
  const toggle = (zid: string, on: boolean) => onChange(on ? [...value, zid] : value.filter((v) => v !== zid))
  return (
    <div
      id={id}
      role="group"
      aria-invalid={invalid || undefined}
      className="max-h-48 space-y-2 overflow-y-auto rounded-md border p-3 aria-invalid:border-destructive"
    >
      {items.map((z) => {
        const zid = z.id ?? ""
        return (
          <div key={zid} className="flex items-center gap-2">
            <Checkbox id={`${id}-${zid}`} checked={value.includes(zid)} onCheckedChange={(v) => toggle(zid, v === true)} />
            <Label htmlFor={`${id}-${zid}`} className="font-mono text-sm font-normal">
              {z.name}
            </Label>
          </div>
        )
      })}
      {gone.map((zid) => (
        <div key={zid} className="flex items-center gap-2">
          <Checkbox id={`${id}-${zid}`} checked onCheckedChange={() => toggle(zid, false)} />
          <Label htmlFor={`${id}-${zid}`} className="text-sm font-normal text-muted-foreground">
            {t("zone supprimée")}
          </Label>
        </div>
      ))}
    </div>
  )
}

/** Names of the zones of a list of ids ("zone supprimée" for a missing one). */
export function useZoneNames() {
  const zones = useQuery(zonesQuery)
  const byId = new Map((zones.data?.items ?? []).map((z) => [z.id ?? "", z.name ?? ""]))
  return (ids: string[] | null | undefined) => (ids ?? []).map((id) => byId.get(id) ?? t("zone supprimée"))
}
