import { Link } from "react-router"
import { useQuery } from "@tanstack/react-query"
import {
  Ban,
  Check,
  CirclePause,
  Globe,
  ListChecks,
  ListFilter,
  Loader2,
  type LucideIcon,
  Percent,
  Play,
  SearchCheck,
  ShieldBan,
  ShieldCheck,
} from "lucide-react"
import { blockingStatusQuery, blockRulesQuery } from "@/api/queries"
import type { BlockingStatus } from "@/api/types"
import { SiteLogo } from "@/components/site-logo"
import { LoadError } from "@/components/form-field"
import { WriteGuard } from "@/components/read-only"
import { Skeleton } from "@/components/ui/skeleton"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { usePermissions } from "@/hooks/use-cluster"
import { blockedPercent, fmtInt, formatUntil, pauseChoices, useAddRule, usePauseBlocking } from "@/lib/blocking"
import { errorMessage } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { cn } from "@/lib/utils"

/** "actif" / "en pause jusqu'à 14:35" / "désactivé", with its tone. */
export function blockingState(s?: BlockingStatus): { label: string; tone: "ok" | "paused" | "off" } {
  if (!s) return { label: "—", tone: "off" }
  if (s.enabled === false) return { label: t("Module désactivé"), tone: "off" }
  if (s.paused) {
    const until = formatUntil(s.pausedUntil)
    return { label: until ? t("En pause jusqu'à {d}", { d: until }) : t("En pause"), tone: "paused" }
  }
  return { label: t("Actif"), tone: "ok" }
}

function Stat({ label, value, className, icon: Icon }: { label: string; value: string; className?: string; icon: LucideIcon }) {
  return (
    <div className="p-3">
      <div className={cn("text-xl font-bold tabular-nums", className)}>{value}</div>
      <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
        <Icon className="size-3.5 shrink-0 text-brand" aria-hidden />
        {label}
      </div>
    </div>
  )
}

/** State, pause buttons and counters (refreshed every 5 s). */
export function StatusCard() {
  const perms = usePermissions()
  const status = useQuery(blockingStatusQuery)
  const pause = usePauseBlocking()
  const s = status.data
  const state = blockingState(s)
  const Icon = state.tone === "paused" ? CirclePause : state.tone === "ok" ? ShieldCheck : ShieldBan
  const busy = pause.isPending ? pause.variables : undefined

  return (
    <Card data-testid="blocking-status">
      <CardContent className="space-y-5">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div className="flex items-center gap-4">
            <div
              className={cn(
                "flex size-14 shrink-0 items-center justify-center rounded-full",
                state.tone === "ok" && "bg-success/15 text-success",
                state.tone === "paused" && "bg-warning/15 text-warning",
                state.tone === "off" && "bg-muted text-muted-foreground",
              )}
            >
              <Icon className="size-7" />
            </div>
            <div className="min-w-0">
              {status.isPending ? (
                <Skeleton className="h-7 w-40" />
              ) : (
                <p
                  data-testid="blocking-state"
                  className={cn(
                    "text-2xl font-semibold tracking-tight",
                    state.tone === "ok" && "text-success",
                    state.tone === "paused" && "text-warning",
                  )}
                >
                  {state.label}
                </p>
              )}
              <p className="text-sm text-muted-foreground">
                {status.isError
                  ? errorMessage(status.error)
                  : state.tone === "paused"
                    ? t("Tous les noms sont résolus normalement pendant la pause.")
                    : state.tone === "off"
                      ? s
                        ? `${t("Aucun domaine n'est bloqué : toutes les requêtes sont résolues normalement.")} `
                        : ""
                      : t("Module actif : les domaines des listes ne sont pas résolus.")}
                {s?.enabled === false &&
                  (perms.allowed("admin") ? (
                    <>
                      {t("Activez le module dans")}{" "}
                      <Link to="/settings?tab=modules" className="underline underline-offset-2">
                        {t("Paramètres › Modules")}
                      </Link>
                      .
                    </>
                  ) : (
                    t("Un administrateur peut activer le module.")
                  ))}
              </p>
            </div>
          </div>
          {perms.allowed("config.write") && s?.enabled !== false && (
            <WriteGuard className="flex-wrap gap-2">
              <div className="flex flex-wrap items-center gap-2">
                {s?.paused && (
                  <Button onClick={() => pause.mutate(0)} disabled={pause.isPending}>
                    {busy === 0 ? <Loader2 className="animate-spin" /> : <Play />} {t("Reprendre")}
                  </Button>
                )}
                {pauseChoices.map((c) => (
                  <Button key={c.minutes} variant="outline" onClick={() => pause.mutate(c.minutes)} disabled={pause.isPending}>
                    {busy === c.minutes ? <Loader2 className="animate-spin" /> : c.minutes === 5 && <CirclePause />}
                    {c.label}
                  </Button>
                ))}
              </div>
            </WriteGuard>
          )}
        </div>
        <div className="ruled-grid grid-cols-2 rounded-lg sm:grid-cols-3 lg:grid-cols-[repeat(auto-fit,minmax(9rem,1fr))]">
          <Stat icon={SearchCheck} label={t("Requêtes vérifiées")} value={s ? fmtInt.format(s.queries ?? 0) : "—"} />
          <Stat icon={Ban} label={t("Requêtes bloquées")} value={s ? fmtInt.format(s.blocked ?? 0) : "—"} />
          <Stat icon={Percent} label={t("Part bloquée")} value={blockedPercent(s)} className={(s?.blocked ?? 0) > 0 ? "text-destructive" : undefined} />
          {(s?.rewritten ?? 0) > 0 && <Stat icon={ListFilter} label={t("Recherches filtrées")} value={fmtInt.format(s?.rewritten ?? 0)} />}
          <Stat icon={Globe} label={t("Domaines chargés")} value={s ? fmtInt.format(s.domains ?? 0) : "—"} />
          <Stat icon={ListChecks} label={t("Listes")} value={s ? fmtInt.format(s.lists ?? 0) : "—"} />
        </div>
        <p className="text-xs text-muted-foreground">{t("Compteurs de ce nœud depuis son démarrage. Mis à jour toutes les 5 s.")}</p>
      </CardContent>
    </Card>
  )
}

/** Top 10 blocked domains, with a quick "allow" action. */
export function TopBlockedCard() {
  const perms = usePermissions()
  const status = useQuery(blockingStatusQuery)
  const rules = useQuery(blockRulesQuery)
  const add = useAddRule()
  const top = (status.data?.top ?? []).slice(0, 10)
  const allowed = new Set((rules.data?.items ?? []).filter((r) => r.kind === "allow").map((r) => r.domain))
  const canAllow = perms.can("config.write")

  return (
    <Card className="gap-4">
      <CardHeader>
        <CardTitle icon={ShieldBan}>{t("Les plus bloqués")}</CardTitle>
        <CardDescription>{t("Si un site utile ne marche plus, autorisez son domaine.")}</CardDescription>
      </CardHeader>
      <CardContent>
        {status.isError && !status.data ? (
          <LoadError error={status.error} onRetry={() => void status.refetch()} retrying={status.isFetching} />
        ) : top.length === 0 ? (
          <p className="rounded-lg border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
            {status.isPending ? t("Chargement…") : t("Rien de bloqué pour l'instant.")}
          </p>
        ) : (
          <div className="rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className="text-xs text-muted-foreground">{t("Domaine")}</TableHead>
                  <TableHead className="text-right text-xs text-muted-foreground">{t("Bloqué")}</TableHead>
                  {canAllow && <TableHead className="w-0" />}
                </TableRow>
              </TableHeader>
              <TableBody>
                {top.map((x) => {
                  const ok = allowed.has(x.domain)
                  const busy = add.isPending && add.variables?.domain === x.domain
                  return (
                    <TableRow key={x.domain}>
                      <TableCell className="max-w-[11rem] truncate font-mono text-xs sm:max-w-[16rem]" title={x.domain}>
                        <SiteLogo domain={x.domain} className="mr-2 inline-flex align-middle" />
                        {x.domain}
                      </TableCell>
                      <TableCell className="text-right tabular-nums">{fmtInt.format(x.count ?? 0)}</TableCell>
                      {canAllow && (
                        <TableCell className="text-right">
                          {ok ? (
                            <Badge variant="outline" className="border-success/40 text-success">
                              <Check /> {t("autorisé")}
                            </Badge>
                          ) : (
                            <Button
                              variant="outline"
                              size="xs"
                              disabled={busy}
                              aria-label={t("Autoriser {name}", { name: x.domain ?? "" })}
                              onClick={() => x.domain && add.mutate({ domain: x.domain, kind: "allow", comment: t("Autorisé depuis les plus bloqués") })}
                            >
                              {busy && <Loader2 className="animate-spin" />} {t("Autoriser")}
                            </Button>
                          )}
                        </TableCell>
                      )}
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
    </Card>
  )
}
