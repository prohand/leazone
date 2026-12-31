import * as React from "react"
import { useSearchParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ArrowDown, ArrowUp, FlaskConical, Forward, Gauge, Globe, Loader2, Pencil, Plus, ShieldCheck, Trash2, TriangleAlert } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { dnsSettingsQuery, forwardersQuery, qk } from "@/api/queries"
import type { Forwarder, ForwarderInput } from "@/api/types"
import { Link } from "react-router"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { EmptyState } from "@/components/empty-state"
import { PageHeader } from "@/components/page-header"
import { BlockSpinner } from "@/components/spinner"
import { StatusDot } from "@/components/status-dot"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Switch } from "@/components/ui/switch"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { WriteGuard } from "@/components/read-only"
import { KeyExchange } from "@/components/key-exchange"
import { LoadError } from "@/components/form-field"
import { useUndoToast } from "@/components/undo-toast"
import { usePermissions } from "@/hooks/use-cluster"
import { formatLatency, forwarderTarget, protocolLabel } from "@/lib/dns"
import { formatDateTime } from "@/lib/format"
import { t } from "@/lib/i18n"
import { serverText } from "@/lib/server-text"
import { ForwarderDialog } from "./forwarder-dialog"
import { LocalZoneNotice } from "./local-zone-notice"

/** Full input of a saved forwarder, used for PUT (enable switch, reorder). */
function inputOf(f: Forwarder, patch: Partial<ForwarderInput> = {}): ForwarderInput {
  const { id: _id, health: _health, ...rest } = f
  return { ...rest, protocol: f.protocol ?? "udp", ...patch }
}

function Health({ f }: { f: Forwarder }) {
  const h = f.health
  if (f.enabled === false) return <Badge variant="outline">{t("désactivé")}</Badge>
  if (!h || !h.lastCheckAt)
    return <StatusDot tone="off" label={<span className="text-xs text-muted-foreground">{t("pas encore testé")}</span>} />
  // Measured in the same way for all of them: what the order is made from.
  const latency = h.speedMs ? t("moyenne {ms}", { ms: formatLatency(h.speedMs) }) : formatLatency(h.lastLatencyMs)
  if (h.healthy)
    return (
      <span title={h.lastCheckAt ? t("Vérifié le {d}", { d: formatDateTime(h.lastCheckAt) }) : undefined}>
        <StatusDot tone="ok" label={<span className="text-xs text-muted-foreground tabular-nums">{latency || "OK"}</span>} />
      </span>
    )
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span tabIndex={0} className="cursor-help">
          <StatusDot tone="error" label={<span className="text-xs text-destructive">{t("en panne")}</span>} />
        </span>
      </TooltipTrigger>
      <TooltipContent className="max-w-xs">{serverText(h.lastError) || t("Ne répond pas.")}</TooltipContent>
    </Tooltip>
  )
}

function ForwarderRow({
  f,
  index,
  count,
  canEdit,
  busy,
  onTest,
  testing,
  onToggle,
  onMove,
  onEdit,
  onDelete,
}: {
  f: Forwarder
  index: number
  count: number
  canEdit: boolean
  busy: boolean
  testing: boolean
  onTest: () => void
  onToggle: (v: boolean) => void
  onMove: (dir: -1 | 1) => void
  onEdit: () => void
  onDelete: () => void
}) {
  const tls = f.protocol === "dot" || f.protocol === "doh"
  return (
    <li className="flex flex-col gap-3 px-4 py-3 sm:flex-row sm:items-center">
      <div className="flex min-w-0 flex-1 items-start gap-3">
        <span className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full border text-xs font-medium tabular-nums">
          {index + 1}
        </span>
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="outline" className="font-mono">
              {protocolLabel[f.protocol ?? "udp"]}
            </Badge>
            <span className="truncate font-mono text-sm" title={forwarderTarget(f)}>
              {forwarderTarget(f)}
            </span>
            {f.protocol === "doh" && f.address && (
              <span className="text-xs text-muted-foreground">via {f.address}</span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <Health f={f} />
            {tls && f.protocol === "dot" && f.tlsServerName && (
              <span className="font-mono text-xs text-muted-foreground">{f.tlsServerName}</span>
            )}
            {tls &&
              (f.tlsVerify === false ? (
                <Badge variant="outline" className="border-warning/50 text-warning">
                  <TriangleAlert /> {t("certificat non vérifié")}
                </Badge>
              ) : (
                <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
                  <ShieldCheck className="size-3.5" /> {t("vérification TLS")}
                </span>
              ))}
            {tls && f.enabled !== false && f.health?.keyExchange && <KeyExchange value={f.health.keyExchange} className="text-xs" />}
          </div>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-1 sm:flex-nowrap">
        <Button variant="outline" size="sm" onClick={onTest} disabled={testing} aria-label={t("Tester {name}", { name: forwarderTarget(f) })}>
          {testing ? <Loader2 className="animate-spin" /> : <FlaskConical />} {t("Tester")}
        </Button>
        {canEdit && (
          <>
            <Switch
              className="mx-2"
              checked={f.enabled !== false}
              disabled={busy}
              onCheckedChange={onToggle}
              aria-label={f.enabled === false ? t("Activer {name}", { name: forwarderTarget(f) }) : t("Désactiver {name}", { name: forwarderTarget(f) })}
            />
            <Button variant="ghost" size="icon-sm" aria-label={t("Monter {name}", { name: forwarderTarget(f) })} disabled={busy || index === 0} onClick={() => onMove(-1)}>
              <ArrowUp />
            </Button>
            <Button
              variant="ghost"
              size="icon-sm"
              aria-label={t("Descendre {name}", { name: forwarderTarget(f) })}
              disabled={busy || index === count - 1}
              onClick={() => onMove(1)}
            >
              <ArrowDown />
            </Button>
            <Button variant="ghost" size="icon-sm" aria-label={t("Modifier {name}", { name: forwarderTarget(f) })} onClick={onEdit}>
              <Pencil />
            </Button>
            <Button
              variant="ghost"
              size="icon-sm"
              aria-label={t("Supprimer {name}", { name: forwarderTarget(f) })}
              className="text-muted-foreground hover:text-destructive"
              onClick={onDelete}
            >
              <Trash2 />
            </Button>
          </>
        )}
      </div>
    </li>
  )
}

export default function ForwardersPage() {
  const qc = useQueryClient()
  const perms = usePermissions()
  const canEdit = perms.can("config.write")
  const [params, setParams] = useSearchParams()
  const list = useQuery(forwardersQuery)
  const settings = useQuery(dnsSettingsQuery).data
  const recursive = settings?.recursive ?? false
  const fastest = !recursive && settings?.forwarderMode === "fastest"
  const [editing, setEditing] = React.useState<{ forwarder: Forwarder | null; domain?: string } | null>(null)
  const [deleting, setDeleting] = React.useState<Forwarder | null>(null)

  // ⌘K "Ajouter un redirecteur" lands here with ?new=1.
  React.useEffect(() => {
    if (params.get("new") === "1") {
      if (canEdit) setEditing({ forwarder: null })
      setParams({}, { replace: true })
    }
  }, [params, setParams, canEdit])

  // Resolves once the new list is there: a change sends the whole forwarder,
  // so the controls stay disabled (update.isPending) until then.
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: qk.dnsStatus })
    return qc.invalidateQueries({ queryKey: qk.forwarders })
  }

  const update = useMutation({
    mutationFn: (v: { f: Forwarder; patch: Partial<ForwarderInput> }) =>
      api.put("/dns/forwarders/{id}", { params: { id: v.f.id ?? "" }, body: inputOf(v.f, v.patch) }),
    onSettled: refresh,
  })
  const undoToast = useUndoToast()
  const remove = useMutation({
    mutationFn: (id: string) => api.deleteTracked("/dns/forwarders/{id}", { params: { id } }),
    onSuccess: (entry) => {
      undoToast(t("Redirecteur supprimé."), entry)
      void refresh()
    },
  })
  const test = useMutation({
    mutationFn: (f: Forwarder) => api.post("/dns/forwarders/{id}/test", { params: { id: f.id ?? "" } }),
    onSuccess: (r, f) => {
      const answers = (r.answers ?? []).slice(0, 3).join("\n")
      if (r.ok)
        toast.success(t("{name} répond en {ms}", { name: forwarderTarget(f), ms: formatLatency(r.latencyMs) }), {
          description: answers || r.rcode,
        })
      else toast.error(t("{name} ne répond pas", { name: forwarderTarget(f) }), { description: serverText(r.error) || r.rcode })
      void qc.invalidateQueries({ queryKey: qk.forwarders })
    },
  })

  // Group by domain ("" = global), each group sorted by position.
  const groups = React.useMemo(() => {
    const map = new Map<string, Forwarder[]>()
    for (const f of list.data?.items ?? []) {
      const d = (f.domain ?? "").replace(/\.$/, "")
      map.set(d, [...(map.get(d) ?? []), f])
    }
    for (const arr of map.values()) arr.sort((a, b) => (a.position ?? 0) - (b.position ?? 0))
    const global = map.get("") ?? []
    map.delete("")
    const conditional = [...map.entries()].sort(([a], [b]) => a.localeCompare(b))
    return { global, conditional }
  }, [list.data])

  const testingId = test.isPending ? test.variables?.id : undefined

  const renderList = (items: Forwarder[], inCard = false) => (
    <ul className={inCard ? "divide-y border-t" : "divide-y rounded-lg border bg-card"}>
      {items.map((f, i) => (
        <ForwarderRow
          key={f.id}
          f={f}
          index={i}
          count={items.length}
          canEdit={canEdit}
          busy={update.isPending}
          testing={testingId === f.id}
          onTest={() => test.mutate(f)}
          onToggle={(v) =>
            update.mutate(
              { f, patch: { enabled: v } },
              { onSuccess: () => toast.success(v ? t("Redirecteur activé.") : t("Redirecteur désactivé.")) },
            )
          }
          onMove={(dir) => update.mutate({ f, patch: { position: i + dir } })}
          onEdit={() => setEditing({ forwarder: f })}
          onDelete={() => setDeleting(f)}
        />
      ))}
    </ul>
  )

  return (
    <>
      <PageHeader
        title={t("Redirecteurs")}
        description={
          fastest
            ? t("Serveurs DNS qui résolvent les noms externes. Si un redirecteur ne répond pas, Leazone passe au suivant.")
            : t("Serveurs DNS qui résolvent les noms externes, dans l'ordre : si un redirecteur ne répond pas, Leazone passe au suivant.")
        }
        actions={
          perms.allowed("config.write") && (
            <WriteGuard>
              <Button onClick={() => setEditing({ forwarder: null })} data-shortcut="new" aria-keyshortcuts="n">
                <Plus /> {t("Ajouter un redirecteur")}
              </Button>
            </WriteGuard>
          )
        }
      />
      {list.isPending ? (
        <BlockSpinner />
      ) : list.isError && !list.data ? (
        <LoadError error={list.error} onRetry={() => void list.refetch()} retrying={list.isFetching} />
      ) : (
        <div className="space-y-8">
          <section className="space-y-3">
            <div>
              <h2 className="text-lg font-semibold">{t("Redirecteurs globaux")}</h2>
              <p className="text-sm text-muted-foreground">{t("Utilisés pour tous les noms qui ne sont pas dans une zone locale.")}</p>
            </div>
            {recursive && (
              <div className="flex items-start gap-3 rounded-md border border-brand/30 bg-brand/5 p-3 text-sm" data-testid="recursive-note">
                <Globe className="mt-0.5 size-4 shrink-0 text-brand" />
                <p>
                  <span className="font-medium">{t("Résolution récursive active :")}</span>{" "}
                  {t(
                    "Leazone interroge lui-même les serveurs racine, les redirecteurs globaux ne sont pas utilisés. Les redirecteurs conditionnels restent utilisés.",
                  )}{" "}
                  <Link to="/settings?tab=dns" className="text-brand hover:underline">
                    {t("Paramètres DNS")}
                  </Link>
                </p>
              </div>
            )}
            {fastest && groups.global.length > 1 && (
              <div className="flex items-start gap-3 rounded-md border border-brand/30 bg-brand/5 p-3 text-sm" data-testid="fastest-note">
                <Gauge className="mt-0.5 size-4 shrink-0 text-brand" />
                <p>
                  <span className="font-medium">{t("Le plus rapide d'abord :")}</span>{" "}
                  {t("Leazone mesure chaque redirecteur toutes les 30 secondes et utilise le plus rapide. L'ordre de la liste ne compte pas.")}{" "}
                  <Link to="/settings?tab=dns" className="text-brand hover:underline">
                    {t("Paramètres DNS")}
                  </Link>
                </p>
              </div>
            )}
            {groups.global.length === 0 && recursive ? null : groups.global.length === 0 ? (
              <EmptyState
                icon={Forward}
                title={t("Aucun redirecteur global")}
                description={t("Sans redirecteur, Leazone ne répond qu'aux noms de ses zones locales.")}
                action={
                  canEdit && (
                    <Button onClick={() => setEditing({ forwarder: null })}>
                      <Plus /> {t("Ajouter un redirecteur")}
                    </Button>
                  )
                }
                className="py-10"
              />
            ) : (
              renderList(groups.global)
            )}
          </section>

          <section className="space-y-3">
            <div>
              <h2 className="text-lg font-semibold">{t("Redirecteurs conditionnels")}</h2>
              <p className="text-sm text-muted-foreground">
                {t("Envoient un domaine précis (et ses sous-domaines) à un autre serveur, par exemple le DNS de l'entreprise.")}
              </p>
            </div>
            {groups.conditional.length === 0 ? (
              <p className="rounded-lg border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
                {t("Aucun redirecteur conditionnel.")}
              </p>
            ) : (
              groups.conditional.map(([domain, items]) => (
                <Card key={domain} className="gap-3 pt-4 pb-0">
                  <CardHeader className="flex flex-row items-center justify-between gap-2 px-4">
                    <div>
                      <CardTitle className="font-mono text-base">{domain}</CardTitle>
                      <CardDescription>{t("et ses sous-domaines")}</CardDescription>
                    </div>
                    {canEdit && (
                      <Button variant="outline" size="sm" onClick={() => setEditing({ forwarder: null, domain })}>
                        <Plus /> {t("Ajouter")}
                      </Button>
                    )}
                  </CardHeader>
                  {items.some((f) => f.enabled !== false) && (
                    <div className="px-4 empty:hidden">
                      <LocalZoneNotice domain={domain} />
                    </div>
                  )}
                  <CardContent className="px-0">{renderList(items, true)}</CardContent>
                </Card>
              ))
            )}
          </section>
        </div>
      )}

      <ForwarderDialog
        open={!!editing}
        onOpenChange={(o) => !o && setEditing(null)}
        forwarder={editing?.forwarder ?? null}
        defaultDomain={editing?.domain}
      />
      {deleting && (
        <ConfirmDialog
          open={!!deleting}
          onOpenChange={(o) => !o && setDeleting(null)}
          title={t("Supprimer ce redirecteur ?")}
          description={
            <>
              <span className="font-mono">{forwarderTarget(deleting)}</span>
              {deleting.domain ? t(" pour {d}", { d: deleting.domain }) : ""} {t("ne sera plus utilisé.")}
            </>
          }
          confirmLabel={t("Supprimer")}
          destructive
          onConfirm={() => remove.mutateAsync(deleting.id ?? "")}
        />
      )}
    </>
  )
}
