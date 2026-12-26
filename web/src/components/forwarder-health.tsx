import { useQuery } from "@tanstack/react-query"
import { forwardersQuery } from "@/api/queries"
import type { Forwarder, ForwarderConfig } from "@/api/types"
import { Sparkline } from "@/components/time-chart"
import { forwarderTarget, protocolLabel } from "@/lib/dns"
import { cn } from "@/lib/utils"
import { LOCALE, PCT } from "@/lib/format"
import { t } from "@/lib/i18n"
import { serverText } from "@/lib/server-text"

/*
 * Health of the forwarders: availability and answer time over a period
 * (samples taken each minute by the server), optionally with the state now.
 */

export type ForwarderRow = {
  id?: string
  /** State now (dashboard); undefined on the statistics page. */
  healthy?: boolean
  latencyMs?: number
  error?: string
  upPct?: number | null
  avgMs?: number | null
  series?: { avgMs?: number | null }[]
  /** The forwarder as configured (dashboard, live): no need for the forwarder list. */
  config?: ForwarderConfig | null
}

const pct = (v?: number | null) => (v === null || v === undefined ? "—" : `${v.toLocaleString(LOCALE, { maximumFractionDigits: 1 })}${PCT}`)
const ms = (v?: number | null) =>
  v === null || v === undefined || v <= 0 ? "—" : `${v.toLocaleString(LOCALE, { maximumFractionDigits: v < 10 ? 1 : 0 })} ms`

export function ForwarderHealth({ rows, live, periodLabel }: { rows: ForwarderRow[]; live?: boolean; periodLabel: string }) {
  // The forwarder list is only needed for rows without their configuration (statistics page).
  const fq = useQuery({ ...forwardersQuery, enabled: rows.some((r) => !r.config) })
  const byId = new Map<string | undefined, ForwarderConfig>((fq.data?.items ?? []).map((f: Forwarder) => [f.id, f]))
  for (const r of rows) if (r.config) byId.set(r.id, r.config)
  // Forwarders deleted since: left out (no name to show).
  const list = rows.filter((r) => byId.has(r.id) || !fq.data)
  if (list.length === 0) return <p className="text-sm text-muted-foreground">{t("Aucun redirecteur configuré.")}</p>
  return (
    <div className="-mx-2 overflow-x-auto">
      <table data-stacked className="w-full text-sm sm:min-w-[420px]">
        <thead className="text-xs text-muted-foreground">
          <tr className="border-b">
            <th className="px-2 py-2 text-left font-medium">{t("Redirecteur")}</th>
            {live && <th className="px-2 py-2 text-right font-medium">{t("Maintenant")}</th>}
            <th className="px-2 py-2 text-right font-medium">{t("Disponible")}</th>
            <th className="px-2 py-2 text-right font-medium">{t("Moyenne")}</th>
            <th className="w-[28%] px-2 py-2 text-left font-medium">{periodLabel}</th>
          </tr>
        </thead>
        <tbody>
          {list.map((r) => {
            const f = byId.get(r.id)
            const down = live ? r.healthy === false : (r.upPct ?? 100) < 50
            return (
              <tr key={r.id} className="border-b last:border-0" data-testid="forwarder-health-row">
                <td className="px-2 py-2 max-sm:flex-wrap max-sm:!gap-x-2 max-sm:!gap-y-0">
                  <div className="flex items-center gap-2">
                    {live && (
                      <span
                        className={cn("size-2 shrink-0 rounded-full", r.healthy ? "bg-success" : "bg-destructive")}
                        aria-label={r.healthy ? t("répond") : t("ne répond pas")}
                      />
                    )}
                    <span className="truncate font-mono text-xs" title={f ? forwarderTarget(f) : r.id}>
                      {f ? forwarderTarget(f) : r.id}
                    </span>
                  </div>
                  <div className={cn("text-xs text-muted-foreground", live && "pl-4")}>
                    {f ? protocolLabel[f.protocol ?? "udp"] : ""}
                    {f?.protocol === "doh" && f.address ? (
                      <>
                        {" · via "}
                        <span className="font-mono">{f.address}</span>
                      </>
                    ) : null}
                    {f?.domain ? t(" · pour {d}", { d: f.domain.replace(/\.$/, "") }) : ""}
                    {f && f.enabled === false ? t(" · désactivé") : ""}
                  </div>
                </td>
                {live && (
                  <td data-label={t("Maintenant")} className={cn("px-2 py-2 text-right text-xs tabular-nums", !r.healthy && "text-destructive")} title={serverText(r.error) || undefined}>
                    {r.healthy ? ms(r.latencyMs) : serverText(r.error) || t("en échec")}
                  </td>
                )}
                <td data-label={t("Disponible")} className={cn("px-2 py-2 text-right text-xs tabular-nums", (r.upPct ?? 100) < 99 && "text-warning", down && "text-destructive")}>
                  {pct(r.upPct)}
                </td>
                <td data-label={t("Moyenne")} className="px-2 py-2 text-right text-xs tabular-nums">{ms(r.avgMs)}</td>
                <td data-label={periodLabel} className="px-2 py-2">
                  <Sparkline values={(r.series ?? []).map((p) => p.avgMs ?? null)} color={down ? 5 : 1} />
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
