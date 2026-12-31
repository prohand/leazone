import * as React from "react"
import { useLocation, useNavigate } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import {
  ArrowLeftRight,
  CircleCheck,
  Crown,
  FileDiff,
  GitCompareArrows,
  History,
  Layers,
  type LucideIcon,
  Network,
  Radar,
  RefreshCw,
  Server,
  Tag,
  TriangleAlert,
} from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { KeyExchange } from "@/components/key-exchange"
import { clusterQuery, qk } from "@/api/queries"
import type { ClusterGap, ClusterNode, ClusterTerm, ClusterView, ClusterWitness } from "@/api/types"
import { ClusterRoleBadge } from "@/components/cluster"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { PageHeader } from "@/components/page-header"
import { BlockSpinner } from "@/components/spinner"
import { StatusDot } from "@/components/status-dot"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { LoadError } from "@/components/form-field"
import { usePermissions } from "@/hooks/use-cluster"
import { formatLatency } from "@/lib/dns"
import { formatAgo, formatDateTime } from "@/lib/format"
import { t } from "@/lib/i18n"
import { cn } from "@/lib/utils"
import { serverText } from "@/lib/server-text"
import { witnessState } from "@/lib/topology"
import { ConflictsCard } from "./conflicts-card"
import { ClusterKeyCard } from "./key-card"
import { SettingsCard } from "./settings-card"
import { TopologyCard } from "./topology"
import { ClusterSetupCard, CreateClusterCard } from "./setup-card"

type Confirm = "resync" | "failback" | "promote" | null

export default function ClusterPage() {
  const qc = useQueryClient()
  // Same cache entry as the read-only banner, refreshed faster while this page
  // is open, but only when HA is on (otherwise nothing moves on its own).
  const query = useQuery({ ...clusterQuery, refetchInterval: (q) => (q.state.data?.enabled ? 2_000 : false) })
  const perms = usePermissions()
  const isAdmin = perms.allowed("admin")
  const [confirm, setConfirm] = React.useState<Confirm>(null)
  const [showConflicts, setShowConflicts] = React.useState(false)
  const location = useLocation()
  const navigate = useNavigate()

  const view = query.data
  const isPrimary = view?.role === "primary"

  // ⌘K actions land here with the navigation state { confirm: "resync" | "failback" }:
  // open the confirmation once. Only the in-app navigation state is read, never a
  // URL parameter: an outside link must not open this dialog for a signed-in admin.
  const requested = (location.state as { confirm?: unknown } | null)?.confirm
  React.useEffect(() => {
    if (!requested || !view) return
    if (isAdmin && view.enabled && (requested === "resync" || (requested === "failback" && isPrimary))) {
      setConfirm(requested)
    }
    navigate({ pathname: location.pathname, search: location.search, hash: location.hash }, { replace: true, state: null })
  }, [requested, view, isAdmin, isPrimary, navigate, location.pathname, location.search, location.hash])

  const onView = (v: ClusterView | undefined) => {
    if (v) qc.setQueryData(qk.cluster, v)
    void qc.invalidateQueries({ queryKey: qk.cluster })
  }
  const resync = useMutation({
    mutationFn: () => api.post("/cluster/resync"),
    onSuccess: (v) => {
      onView(v)
      toast.success(isPrimary ? t("Resynchro demandée aux nœuds secondaires.") : t("Resynchro lancée : ce nœud recopie la configuration du primaire."))
    },
  })
  const failback = useMutation({
    mutationFn: () => api.post("/cluster/failback"),
    onSuccess: (v) => {
      onView(v)
      toast.success(t("Rebascule effectuée : l'autre nœud est maintenant primaire."))
    },
  })
  const promote = useMutation({
    mutationFn: () => api.post("/cluster/promote"),
    onSuccess: (v) => {
      onView(v)
      toast.success(t("Ce nœud est maintenant primaire."))
    },
  })

  if (query.isPending) return <BlockSpinner />
  // A failed refresh keeps the page (and the dialogs open in it): see `stale`.
  if (!view) {
    return (
      <>
        <PageHeader title={t("Cluster")} />
        <LoadError error={query.error} onRetry={() => void query.refetch()} retrying={query.isFetching} />
      </>
    )
  }

  if (!view.enabled) {
    return (
      <>
        <PageHeader title={t("Cluster")} description={t("Haute disponibilité : deux nœuds Leazone et un témoin.")} />
        {isAdmin ? <CreateClusterCard /> : <StandaloneCard />}
      </>
    )
  }

  const nodes = view.nodes ?? []
  const self = nodes.find((n) => n.self)
  const other = nodes.find((n) => !n.self)
  const gaps = view.gaps ?? []
  const pending = view.conflicts ?? 0
  // The last refresh failed: what is shown may no longer be true. Said on the
  // page and in the dialogs that change the role of the nodes.
  const stale = (query.isError || query.isPaused) &&
    t("État du {d}, peut-être dépassé : la dernière actualisation a échoué.", { d: formatDateTime(new Date(query.dataUpdatedAt).toISOString()) })
  const staleNote = stale && <span className="mb-2 block font-medium text-warning">{stale}</span>

  return (
    <>
      <PageHeader
        title={t("Cluster")}
        description={t("Haute disponibilité : état des nœuds, du témoin et de la synchro. Mise à jour toutes les 2 s.")}
        actions={
          isAdmin && (
            <>
              <Button variant="outline" onClick={() => setConfirm("resync")}>
                <RefreshCw /> {t("Forcer la resynchro")}
              </Button>
              {isPrimary ? (
                <Button variant="outline" onClick={() => setConfirm("failback")}>
                  <ArrowLeftRight /> {t("Rebasculer")}
                </Button>
              ) : (
                <Button variant="destructive" onClick={() => setConfirm("promote")}>
                  <Crown /> {t("Promouvoir ce nœud")}
                </Button>
              )}
            </>
          )
        }
      />

      {stale && (
        <p role="status" className="mb-4 flex items-start gap-2 text-sm text-warning" data-testid="cluster-stale">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden /> {stale}
        </p>
      )}
      <SummaryCard view={view} />
      <TopologyCard view={view} />

      <h2 className="mt-8 mb-3 text-sm font-medium text-muted-foreground">{t("Nœuds")}</h2>
      <div className="grid gap-4 md:grid-cols-2">
        {nodes.map((n) => (
          <NodeCard key={n.id || n.name} node={n} selfSeq={self?.seq} />
        ))}
        {nodes.length < 2 && (
          <Card className="justify-center border-dashed py-10 text-center text-sm text-muted-foreground">
            <CardContent>{t("L'autre nœud n'a pas encore été vu.")}</CardContent>
          </Card>
        )}
      </div>

      <div className="mt-4 grid gap-4 md:grid-cols-2">
        <WitnessCard witness={view.witness} role={self?.role} />
        {view.vip ? <VipCard vip={view.vip} /> : <GapsCard gaps={gaps} />}
      </div>
      {view.vip && (
        <div className="mt-4">
          <GapsCard gaps={gaps} />
        </div>
      )}

      {(pending > 0 || showConflicts) && (
        <div className="mt-4">
          <ConflictsCard pending={pending} isAdmin={isAdmin} onClose={pending > 0 ? undefined : () => setShowConflicts(false)} />
        </div>
      )}
      {pending === 0 && !showConflicts && isAdmin && (
        <p className="mt-3 text-xs text-muted-foreground">
          {t("Aucun conflit en attente.")}{" "}
          <button type="button" className="underline underline-offset-4 hover:text-foreground" onClick={() => setShowConflicts(true)}>
            {t("Voir les conflits déjà traités")}
          </button>
        </p>
      )}

      <div className="mt-4 grid items-start gap-4 lg:grid-cols-2">
        <HistoryCard history={view.history ?? []} epoch={view.epoch} />
        <SettingsCard view={view} isAdmin={isAdmin} />
      </div>
      {isAdmin && (
        <div className="mt-4 grid items-start gap-4 lg:grid-cols-2">
          <ClusterSetupCard />
          <ClusterKeyCard view={view} />
        </div>
      )}

      <ConfirmDialog
        open={confirm === "resync"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={t("Forcer la resynchro ?")}
        description={
          <>
            {staleNote}
            {isPrimary
              ? t("Les nœuds secondaires vont recopier toute la configuration depuis ce nœud. DNS et DHCP continuent de fonctionner pendant la copie.")
              : t("Ce nœud va recopier toute la configuration depuis le primaire. DNS et DHCP continuent de fonctionner pendant la copie.")}
          </>
        }
        confirmLabel={t("Forcer la resynchro")}
        onConfirm={() => resync.mutateAsync()}
      />
      <ConfirmDialog
        open={confirm === "failback"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={t("Rebasculer vers l'autre nœud ?")}
        description={
          <>
            {staleNote}
            {t("Le rôle primaire passe à")} {other?.name ? <strong>{other.name}</strong> : t("l'autre nœud")}.{" "}
            {t("Les modifications sont gelées quelques secondes, le temps de tout copier. Ensuite, la configuration se modifie sur l'autre nœud.")}
          </>
        }
        confirmLabel={t("Rebasculer")}
        onConfirm={() => failback.mutateAsync()}
      />
      <ConfirmDialog
        open={confirm === "promote"}
        onOpenChange={(o) => !o && setConfirm(null)}
        destructive
        title={t("Promouvoir ce nœud en primaire ?")}
        description={
          <span className="block space-y-2">
            {staleNote}
            <span className="block">
              {t("À faire seulement si le primaire est vraiment arrêté (panne, machine éteinte), quand le cluster ne peut pas basculer seul (pas de témoin, ou témoin injoignable).")}
            </span>
            <span className="block font-medium text-destructive">
              {t("Si l'autre nœud tourne encore (par exemple si seul le lien entre les deux est coupé), vous aurez deux primaires : les modifications faites des deux côtés entreront en conflit et le DHCP pourra donner la même adresse deux fois.")}
            </span>
          </span>
        }
        confirmLabel={t("Promouvoir ce nœud")}
        onConfirm={() => promote.mutateAsync()}
      />
    </>
  )
}

/* ------------------------------------------------------------------ */

function StandaloneCard() {
  return (
    <Card>
      <CardHeader className="flex flex-row items-start gap-4">
        <div className="flex size-10 shrink-0 items-center justify-center rounded-full border bg-muted/50">
          <Server className="size-5 text-muted-foreground" />
        </div>
        <div className="space-y-1.5">
          <CardTitle icon={Server}>{t("Nœud seul (haute disponibilité non configurée)")}</CardTitle>
          <CardDescription>
            {t("Avec deux nœuds et un témoin, le DNS et le DHCP continuent de fonctionner si un serveur tombe. Un administrateur peut créer le cluster depuis cette page.")}
          </CardDescription>
        </div>
      </CardHeader>
    </Card>
  )
}

/* ------------------------------------------------------------------ */

function Tile({ label, children, hint }: { label: string; children: React.ReactNode; hint?: React.ReactNode }) {
  return (
    <div className="min-w-0 space-y-1">
      <div className="text-xs font-medium text-muted-foreground">{label}</div>
      <div className="text-lg font-semibold tracking-tight">{children}</div>
      {hint && <div className="text-xs text-muted-foreground">{hint}</div>}
    </div>
  )
}

function SummaryCard({ view }: { view: ClusterView }) {
  const writable = view.writable !== false
  return (
    <Card className="py-5">
      <CardContent className="grid grid-cols-2 gap-x-6 gap-y-5 px-5 lg:grid-cols-4">
        <Tile label={t("Rôle de ce nœud")}>
          <ClusterRoleBadge role={view.role} className="px-2.5 py-1 text-sm" />
        </Tile>
        <Tile label={t("Mandat")} hint={t("Augmente à chaque bascule.")}>
          <span className="tabular-nums">{t("mandat {n}", { n: view.epoch ?? 0 })}</span>
        </Tile>
        <Tile label={t("Version de config")} hint={t("Position dans le journal des modifications.")}>
          <span className="tabular-nums">{view.seq ?? 0}</span>
        </Tile>
        <Tile label={t("Modifications de configuration")}>
          {writable ? (
            <span className="flex items-center gap-1.5 text-success">
              <CircleCheck className="size-4" /> {t("autorisées")}
            </span>
          ) : (
            <span className="block text-sm font-medium text-warning">
              {t("lecture seule")}
              {view.readOnlyReason && <span className="mt-0.5 block text-xs font-normal text-muted-foreground">{serverText(view.readOnlyReason)}</span>}
            </span>
          )}
        </Tile>
      </CardContent>
    </Card>
  )
}

/* ------------------------------------------------------------------ */

function Row({ label, children, className }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("flex items-baseline justify-between gap-3 py-1.5 text-sm", className)}>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 truncate text-right tabular-nums">{children}</dd>
    </div>
  )
}

function NodeCard({ node: n, selfSeq }: { node: ClusterNode; selfSeq?: number }) {
  const behind = !n.self && n.online && selfSeq !== undefined && (n.seq ?? 0) !== selfSeq
  return (
    <Card className={cn("gap-3", n.self && "ring-1 ring-brand/30")} data-testid={`node-${n.name}`}>
      <CardHeader className="flex flex-row items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <CardTitle className="flex flex-wrap items-center gap-2">
            <Server className="size-4 text-muted-foreground" />
            <span className="truncate">{n.name || n.addr || t("nœud")}</span>
            {n.self && <Badge variant="secondary">{t("ce nœud")}</Badge>}
          </CardTitle>
          <CardDescription className="space-x-2">
            {n.addr && <span className="font-mono text-xs">{n.addr}</span>}
            {n.preferredRole && <span className="text-xs">{t("rôle d'origine : {r}", { r: n.preferredRole === "primary" ? t("primaire") : t("secondaire") })}</span>}
          </CardDescription>
        </div>
        <div className="flex shrink-0 flex-col items-end gap-1.5">
          <ClusterRoleBadge role={n.role} />
          {n.partnerDown && (
            <Badge variant="outline" className="border-warning/50 text-warning">
              {t("sert tous les clients DHCP")}
            </Badge>
          )}
        </div>
      </CardHeader>
      <CardContent>
        <dl className="divide-y">
          <Row label={t("État")}>
            <StatusDot tone={n.online ? "ok" : "off"} label={n.online ? t("en ligne") : t("hors ligne")} className="justify-end" />
          </Row>
          {!n.self && <Row label={t("Latence")}>{n.online && n.latencyMs !== undefined ? formatLatency(n.latencyMs) : "—"}</Row>}
          {!n.self && n.keyExchange && (
            <Row label={t("Chiffrement du lien")}>
              <KeyExchange value={n.keyExchange} />
            </Row>
          )}
          {!n.self && <Row label={t("Dernier contact")}>{formatAgo(n.lastSeen)}</Row>}
          <Row label={t("Dernière synchro")}>{formatAgo(n.lastSync)}</Row>
          <Row label={t("Mandat")}>{n.epoch ?? 0}</Row>
          <Row label={t("Version de config")}>
            <span className={cn(behind && "font-medium text-warning")}>
              {n.seq ?? 0}
              {behind && selfSeq !== undefined && t(" (ici : {n})", { n: selfSeq })}
            </span>
          </Row>
          <Row label={t("Version Leazone")}>{n.version ? <span className="font-mono text-xs">{n.version}</span> : "—"}</Row>
        </dl>
        {n.error && (
          <p className="mt-3 flex items-start gap-1.5 text-sm text-destructive">
            <TriangleAlert className="mt-0.5 size-4 shrink-0" />
            <span className="min-w-0 break-words">{serverText(n.error)}</span>
          </p>
        )}
      </CardContent>
    </Card>
  )
}

/* ------------------------------------------------------------------ */

const witnessMode: Record<string, string> = {
  container: t("conteneur témoin"),
  ping: t("IP à pinguer"),
  none: t("aucun"),
}

function WitnessCard({ witness: w, role }: { witness?: ClusterWitness; role: ClusterNode["role"] }) {
  const mode = w?.mode ?? "none"
  const state = witnessState(w, role)
  return (
    <Card className="gap-3" data-testid="witness-card">
      <CardHeader className="flex flex-row items-start justify-between gap-3">
        <div className="space-y-1">
          <CardTitle icon={Radar}>
            {t("Témoin")}
          </CardTitle>
          <CardDescription>{t("Arbitre qui décide quel nœud est primaire.")}</CardDescription>
        </div>
        <Badge variant="outline" className={cn(mode === "ping" && "border-warning/50 text-warning", mode === "none" && "text-muted-foreground")}>
          {witnessMode[mode] ?? mode}
        </Badge>
      </CardHeader>
      <CardContent className="space-y-3">
        {mode !== "none" && (
          <dl className="divide-y">
            <Row label={t("Adresse")}>{w?.address ? <span className="font-mono text-xs">{w.address}</span> : "—"}</Row>
            <Row label={t("Joignable")}>
              <StatusDot
                tone={state === "ok" ? "ok" : state === "down" ? "error" : "off"}
                label={state === "ok" ? t("oui") : state === "unknown" ? t("Témoin suivi par le primaire") : w?.refused ? t("oui, mais en erreur") : t("non")}
                className="justify-end"
              />
            </Row>
            <Row label={w?.refused ? t("Dernière réponse valable") : t("Dernière réponse")}>{formatAgo(w?.lastOk)}</Row>
            {mode === "container" && w?.keyExchange && state !== "down" && (
              <Row label={t("Chiffrement du lien")}>
                <KeyExchange value={w.keyExchange} />
              </Row>
            )}
            {mode === "container" && (w?.epoch ?? 0) > 0 && (
              <Row label={t("Connaît")}>
                {t("mandat {n}", { n: w?.epoch ?? "" })}
                {w?.primary && t(" · primaire {name}", { name: w.primary })}
              </Row>
            )}
          </dl>
        )}
        {w?.error && (
          <p className="flex items-start gap-1.5 text-sm text-destructive">
            <TriangleAlert className="mt-0.5 size-4 shrink-0" />
            <span className="min-w-0 break-words">{serverText(w.error)}</span>
          </p>
        )}
        {mode === "container" && w?.protected === false && (
          <div className="space-y-1 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm text-warning" data-testid="witness-unprotected">
            <p>{t("Témoin non protégé : quelqu'un qui a une copie de sa clé peut bloquer le rôle de primaire.")}</p>
            <p>
              {w.version
                ? t("Quand les deux nœuds sont à jour, refaites sur la machine du témoin les commandes affichées par « Code d'adhésion et clé du témoin » : la nouvelle clé réserve le témoin aux nœuds.")
                : t("Mettez à jour les deux nœuds, puis le témoin (docker compose -f compose/witness.yml pull). Refaites ensuite sur sa machine les commandes affichées par « Code d'adhésion et clé du témoin » : la nouvelle clé réserve le témoin aux nœuds.")}
            </p>
          </div>
        )}
        {mode === "ping" && (
          <p className="rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm text-warning">
            {t("Protection partielle : si seul le lien entre les deux nœuds est coupé, les deux peuvent devenir primaires. Préférez le conteneur témoin.")}
          </p>
        )}
        {mode === "none" && (
          <p className="rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm text-warning">
            {t("Pas de bascule automatique : utilisez « Promouvoir ce nœud » si le primaire est perdu.")}
          </p>
        )}
      </CardContent>
    </Card>
  )
}

function VipCard({ vip }: { vip: NonNullable<ClusterView["vip"]> }) {
  return (
    <Card className="gap-3" data-testid="vip-card">
      <CardHeader>
        <CardTitle icon={Network}>
          {t("IP virtuelle")}
        </CardTitle>
        <CardDescription>{t("Adresse unique qui suit le nœud primaire.")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <dl className="divide-y">
          <Row label={t("Adresse")}>
            <span className="font-mono text-xs">{vip.address || "—"}</span>
          </Row>
          <Row label={t("Interface")}>
            <span className="font-mono text-xs">{vip.interface || "—"}</span>
          </Row>
          <Row label={t("Portée par ce nœud")}>
            <StatusDot tone={vip.heldHere ? "ok" : "off"} label={vip.heldHere ? t("oui") : t("non")} className="justify-end" />
          </Row>
        </dl>
        {vip.error && (
          <p className="flex items-start gap-1.5 text-sm text-destructive">
            <TriangleAlert className="mt-0.5 size-4 shrink-0" />
            <span className="min-w-0 break-words">{serverText(vip.error)}</span>
          </p>
        )}
      </CardContent>
    </Card>
  )
}

/* ------------------------------------------------------------------ */

const gapKinds: Record<string, { icon: LucideIcon; label: string }> = {
  config: { icon: FileDiff, label: t("Configuration") },
  vlan: { icon: Layers, label: "VLAN" },
  version: { icon: Tag, label: t("Versions") },
  sync: { icon: RefreshCw, label: t("Synchro") },
}

function GapsCard({ gaps }: { gaps: ClusterGap[] }) {
  return (
    <Card className="gap-3" data-testid="gaps-card">
      <CardHeader>
        <CardTitle icon={GitCompareArrows}>{t("Écarts détectés")}</CardTitle>
        <CardDescription>{t("Différences entre les nœuds (configuration, VLAN, versions).")}</CardDescription>
      </CardHeader>
      <CardContent>
        {gaps.length === 0 ? (
          <p className="flex items-center gap-2 text-sm text-success">
            <CircleCheck className="size-4" /> {t("Aucun écart")}
          </p>
        ) : (
          <ul className="space-y-2.5">
            {gaps.map((g, i) => {
              const k = gapKinds[g.kind ?? ""] ?? { icon: TriangleAlert, label: g.kind ?? "" }
              return (
                <li key={i} className="flex items-start gap-2.5 text-sm">
                  <k.icon className={cn("mt-0.5 size-4 shrink-0", g.kind === "version" ? "text-destructive" : "text-warning")} aria-label={k.label} />
                  <span className="min-w-0">
                    <span className="font-medium">{t("{l} : ", { l: k.label })}</span>
                    <span className="break-words">{serverText(g.detail)}</span>
                  </span>
                </li>
              )
            })}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}

/* ------------------------------------------------------------------ */

function HistoryCard({ history, epoch }: { history: ClusterTerm[]; epoch?: number }) {
  const [all, setAll] = React.useState(false)
  const shown = all ? history : history.slice(0, 8)
  return (
    <Card className="gap-3" data-testid="history-card">
      <CardHeader>
        <CardTitle icon={History}>{t("Historique des bascules")}</CardTitle>
        <CardDescription>{t("Chaque mandat commence quand un nœud devient primaire. Le plus récent en haut.")}</CardDescription>
      </CardHeader>
      <CardContent>
        {history.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("Aucune bascule pour l'instant.")}</p>
        ) : (
          <ol className="relative space-y-5 border-l pl-5">
            {shown.map((h) => {
              const current = h.epoch === epoch
              return (
                <li key={`${h.epoch}-${h.nodeId}`} className="relative">
                  <span
                    className={cn(
                      "absolute top-1 -left-[25px] size-2.5 rounded-full ring-4 ring-card",
                      current ? "bg-success" : "bg-muted-foreground/40",
                    )}
                    aria-hidden
                  />
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-sm">
                    <span className="font-medium tabular-nums">{t("Mandat {n}", { n: h.epoch ?? "" })}</span>
                    <span className="text-muted-foreground">·</span>
                    <span className="font-medium">{h.name || h.nodeId}</span>
                    {current && (
                      <Badge variant="outline" className="border-success/40 text-success">
                        {t("en cours")}
                      </Badge>
                    )}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {formatDateTime(h.at)}
                    {h.startSeq !== undefined && t(" · à partir de la version {n}", { n: h.startSeq })}
                  </div>
                  {h.reason && <p className="mt-0.5 text-sm break-words">{serverText(h.reason)}</p>}
                </li>
              )
            })}
          </ol>
        )}
        {history.length > shown.length && (
          <Button variant="link" size="sm" className="mt-2 px-0" onClick={() => setAll(true)}>
            {t("Voir les {n} mandats", { n: history.length })}
          </Button>
        )}
      </CardContent>
    </Card>
  )
}
