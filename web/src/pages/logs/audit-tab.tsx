import * as React from "react"
import { useInfiniteQuery } from "@tanstack/react-query"
import { Info, Loader2, Lock, Search } from "lucide-react"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { AuditEntry } from "@/api/types"
import { Filters } from "@/components/filters"
import { EmptyState } from "@/components/empty-state"
import { TableError } from "@/components/data-table"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { useClusterView } from "@/hooks/use-cluster"
import { useDebounced } from "@/hooks/use-debounced"
import { useCurrentUser } from "@/hooks/use-session"
import { formatDateTime } from "@/lib/format"
import { t, tr } from "@/lib/i18n"
import { dayToIso, LAST_DAY } from "@/lib/logs"
import { can } from "@/lib/permissions"
import { serverName, serverText } from "@/lib/server-text"

/** Details holding a message of the server; the others are data, shown as they are. */
const messageKeys = new Set(["error", "reason", "detail", "warning"])
const translated = (key: string, v: unknown) => (typeof v === "string" && messageKeys.has(key) ? serverText(v) : v)

/* Action prefixes written by the server (grep of the audit calls in internal/). */
const actionFilters = [
  { value: "all", label: t("Toutes les actions") },
  { value: "auth.", label: t("Connexions (auth.)") },
  { value: "session.", label: t("Sessions (session.)") },
  { value: "user.", label: t("Utilisateurs (user.)") },
  { value: "passkey.", label: t("Passkeys (passkey.)") },
  { value: "totp.", label: t("Codes à usage unique (totp.)") },
  { value: "recovery_codes.", label: t("Codes de secours (recovery_codes.)") },
  { value: "sso.", label: t("Connexion unique (sso.)") },
  { value: "token.", label: t("Jetons d'API (token.)") },
  { value: "settings.", label: t("Paramètres (settings.)") },
  { value: "tls.", label: t("Certificat HTTPS (tls.)") },
  { value: "modules.", label: t("Modules (modules.)") },
  { value: "interface.", label: t("Interfaces (interface.)") },
  { value: "vlan.", label: t("VLAN (vlan.)") },
  { value: "dns.", label: t("DNS (dns.)") },
  { value: "dnssec.", label: t("DNSSEC (dnssec.)") },
  { value: "dhcp.", label: t("DHCP (dhcp.)") },
  { value: "blocking.", label: t("Blocage (blocking.)") },
  { value: "logs.", label: t("Journaux (logs.)") },
  { value: "backup.", label: t("Sauvegardes (backup.)") },
  { value: "history.", label: t("Historique (history.)") },
  { value: "import.", label: t("Import (import.)") },
  { value: "notify.", label: t("Notifications (notify.)") },
  { value: "setup.", label: t("Premier démarrage (setup.)") },
  { value: "system.", label: t("Système (system.)") },
  { value: "cluster.", label: t("Haute disponibilité (cluster.)") },
]

/** Readable label of the most common actions; the raw code stays visible next to it. */
export const actionLabel: Record<string, string> = {
  "auth.login.success": "Connexion réussie",
  "auth.login.failure": "Échec de connexion",
  "auth.login.password_ok": "Mot de passe accepté (MFA attendu)",
  "auth.login.sso_ok": "Fournisseur d'identité accepté (MFA attendu)",
  "auth.logout": "Déconnexion",
  "auth.mfa.failure": "Échec du second facteur",
  "auth.stepup.success": "Confirmation d'identité",
  "auth.stepup.failure": "Échec de confirmation d'identité",
  "auth.recovery_code.used": "Code de secours utilisé",
  "session.revoke": "Session révoquée",
  "session.revoke_others": t("Autres sessions fermées"),
  "user.create": "Utilisateur créé",
  "user.update": "Utilisateur modifié",
  "user.delete": "Utilisateur supprimé",
  "user.password.change": "Mot de passe changé",
  "user.password_reset": "Mot de passe réinitialisé",
  "user.mfa_reset": "MFA réinitialisé",
  "passkey.add": "Passkey ajoutée",
  "passkey.rename": "Passkey renommée",
  "passkey.remove": "Passkey supprimée",
  "totp.enable": "Application d'authentification activée",
  "totp.disable": "Application d'authentification désactivée",
  "recovery_codes.generate": "Codes de secours générés",
  "sso.link": "Compte lié au fournisseur d'identité",
  "sso.unlink": "Compte dissocié du fournisseur d'identité",
  "sso.allow": "Identité autorisée à demander un compte",
  "token.create": "Jeton d'API créé",
  "token.revoke": "Jeton d'API révoqué",
  "token.refused": t("Jeton d'API refusé (adresse non autorisée)"),
  "settings.update": "Paramètres modifiés",
  "tls.import": "Certificat importé",
  "tls.acme.settings": "Réglages Let's Encrypt modifiés",
  "tls.acme.request": "Certificat Let's Encrypt demandé",
  "tls.acme.issue": "Obtention du certificat Let's Encrypt",
  "notify.test": "Notification d'essai envoyée",
  "setup.code.failure": "Code d'installation refusé",
  "system.restart": "Redémarrage de Leazone",
  "modules.update": "Modules modifiés",
  "interface.update": "Interface modifiée",
  "vlan.create": "VLAN créé",
  "vlan.update": "VLAN modifié",
  "vlan.delete": "VLAN supprimé",
  "dns.zone.create": "Zone créée",
  "dns.zone.update": "Zone modifiée",
  "dns.zone.delete": "Zone supprimée",
  "dns.zone.import": "Zone importée",
  "dns.zone.transfer": "Copie de la zone par d'autres serveurs modifiée",
  "dns.secondary.create": "Zone secondaire créée",
  "dns.secondary.update": "Zone secondaire modifiée",
  "dns.secondary.delete": "Zone secondaire supprimée",
  "dns.secondary.refresh": "Zone secondaire copiée à la demande",
  "dns.record.create": "Enregistrement créé",
  "dns.record.update": "Enregistrement modifié",
  "dns.record.delete": "Enregistrement supprimé",
  "dns.view.create": "Vue DNS créée",
  "dns.view.update": "Vue DNS modifiée",
  "dns.view.delete": "Vue DNS supprimée",
  "dns.forwarder.create": "Redirecteur ajouté",
  "dns.forwarder.update": "Redirecteur modifié",
  "dns.forwarder.delete": "Redirecteur supprimé",
  "dns.settings.update": "Réglages DNS modifiés",
  "dns.cache.flush": "Cache DNS vidé",
  "dns.update": "Mise à jour DNS dynamique",
  "dns.tsig.create": "Clé TSIG créée",
  "dns.tsig.update": "Clé TSIG modifiée",
  "dns.tsig.delete": "Clé TSIG supprimée",
  "dnssec.enable": "DNSSEC activé",
  "dnssec.disable": "DNSSEC désactivé",
  "dnssec.rollover": "Clés DNSSEC renouvelées",
  "dnssec.algorithm": "Changement d'algorithme DNSSEC lancé",
  "dnssec.algorithm-cancelled": "Changement d'algorithme DNSSEC annulé",
  "dnssec.export": "Clés DNSSEC exportées",
  "dnssec.ds-published": "DS déclaré publié",
  "dhcp.scope.create": "Étendue créée",
  "dhcp.scope.update": "Étendue modifiée",
  "dhcp.scope.delete": "Étendue supprimée",
  "dhcp.reservation.create": "Réservation créée",
  "dhcp.reservation.update": "Réservation modifiée",
  "dhcp.reservation.delete": "Réservation supprimée",
  "dhcp.reservation.import": "Réservations importées (CSV)",
  "dhcp.lease.release": "Bail libéré",
  "dhcp.v6.update": "Réglages DHCPv6 modifiés",
  "dhcp.v6.scope.create": "Étendue IPv6 créée",
  "dhcp.v6.scope.update": "Étendue IPv6 modifiée",
  "dhcp.v6.scope.delete": "Étendue IPv6 supprimée",
  "dhcp.v6.reservation.create": "Réservation IPv6 créée",
  "dhcp.v6.reservation.update": "Réservation IPv6 modifiée",
  "dhcp.v6.reservation.delete": "Réservation IPv6 supprimée",
  "dhcp.v6.lease.release": "Bail IPv6 libéré",
  "dhcp.device.update": "Appareil modifié (nom, note, étiquettes)",
  "dhcp.device.forget": "Appareil oublié",
  "dhcp.wake": "Appareil réveillé (Wake-on-LAN)",
  "blocking.pause": "Blocage mis en pause",
  "blocking.resume": "Blocage repris",
  "blocking.refresh": "Listes de blocage actualisées",
  "blocking.settings.update": "Réglages du blocage modifiés",
  "blocking.list.create": "Liste de blocage ajoutée",
  "blocking.list.update": "Liste de blocage modifiée",
  "blocking.list.delete": "Liste de blocage supprimée",
  "blocking.rule.create": "Domaine ajouté (liste noire/blanche)",
  "blocking.rule.delete": "Domaine retiré (liste noire/blanche)",
  "blocking.policy.create": "Règle « où bloquer » ajoutée",
  "blocking.policy.update": "Règle « où bloquer » modifiée",
  "blocking.policy.delete": "Règle « où bloquer » supprimée",
  "blocking.services.update": t("Services bloqués partout modifiés"),
  "blocking.service_rule.create": t("Règle de services ajoutée"),
  "blocking.service_rule.update": t("Règle de services modifiée"),
  "blocking.service_rule.delete": t("Règle de services supprimée"),
  "logs.settings.update": "Conservation des journaux modifiée",
  "logs.purge": "Journaux purgés",
  "backup.create": "Sauvegarde créée",
  "backup.download": "Sauvegarde téléchargée",
  "backup.restore": "Sauvegarde restaurée",
  "history.undo": "Modification annulée",
  "history.revert": "Retour à un état précédent",
  "config.partial": "Modification interrompue",
  "backup.destination.create": t("Destination de sauvegarde ajoutée"),
  "backup.destination.update": t("Destination de sauvegarde modifiée"),
  "backup.destination.delete": t("Destination de sauvegarde supprimée"),
  "backup.destination.test": t("Destination de sauvegarde testée"),
  "backup.destination.send": t("Envoi de sauvegarde demandé"),
  "import.technitium": "Import Technitium",
  "cluster.settings.update": "Réglages HA modifiés",
  "cluster.primary": "Nœud devenu primaire",
  "cluster.stepdown": "Nœud redevenu secondaire",
  "cluster.promote": "Promotion manuelle",
  "cluster.failback": "Retour au nœud préféré",
  "cluster.resync": "Resynchronisation",
  "cluster.conflicts": "Conflits de réplication détectés",
  "cluster.conflict.dismiss": "Conflit ignoré",
  "cluster.conflict.reapply": "Conflit réappliqué",
  "cluster.conflict.dismiss_all": "Tous les conflits ignorés",
  "cluster.conflict.reapply_all": "Tous les conflits réappliqués",
  "cluster.create": "Cluster créé",
  "cluster.join": "Cluster rejoint",
  "cluster.leave": "Cluster quitté",
  "cluster.setup.update": "Configuration du cluster modifiée",
  "cluster.credentials.show": "Code d'adhésion affiché",
  "cluster.key.change": t("Changement de la clé du cluster demandé"),
  "cluster.key.change_without": t("Changement de la clé du cluster demandé sans un des membres"),
  "cluster.key.changed": t("Clé du cluster changée"),
  "cluster.key.cancel": t("Changement de la clé du cluster annulé"),
  "cluster.key.dropped": t("Nouvelle clé du cluster abandonnée"),
}

export function AuditTab() {
  const user = useCurrentUser()
  const [q, setQ] = React.useState("")
  const [action, setAction] = React.useState("all")
  const [result, setResult] = React.useState("all")
  const [node, setNode] = React.useState("all")
  const [from, setFrom] = React.useState("")
  const [to, setTo] = React.useState("")
  const cluster = useClusterView().data
  const nodes = cluster?.enabled ? (cluster.nodes ?? []).filter((n) => n.id) : []
  const search = useDebounced(q.trim(), 300)
  const prefix = action === "all" ? "" : action
  const isAdmin = can(user?.role, "admin")

  // Whole days, local time.
  const filters = {
    result: result === "all" ? "" : result,
    node: node === "all" ? "" : node,
    from: dayToIso(from) ?? "",
    to: dayToIso(to, 1) ?? "",
  }

  const audit = useInfiniteQuery({
    queryKey: qk.audit({ q: search, action: prefix, ...filters }),
    queryFn: ({ pageParam, signal }) =>
      api.get("/audit", {
        query: {
          limit: 50,
          cursor: pageParam || undefined,
          q: search || undefined,
          action: prefix || undefined,
          result: (filters.result || undefined) as "success" | "failure" | undefined,
          node: filters.node || undefined,
          from: filters.from || undefined,
          to: filters.to || undefined,
        },
        signal,
      }),
    initialPageParam: "",
    getNextPageParam: (last) => last.nextCursor || undefined,
    enabled: isAdmin,
  })

  if (!isAdmin) {
    return <EmptyState icon={Lock} title={t("Réservé aux administrateurs")} description={t("Le journal d'audit n'est visible que par les administrateurs.")} />
  }

  const rows = audit.data?.pages.flatMap((p) => p.items ?? []) ?? []

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-32 flex-1 sm:max-w-xs sm:min-w-56">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder={t("Acteur, action, cible…")}
            className="pl-8"
            aria-label={t("Rechercher dans le journal")}
            data-table-search=""
          />
        </div>
        <Filters active={[action !== "all", result !== "all", node !== "all", from, to].filter(Boolean).length}>
          <Select value={action} onValueChange={setAction}>
            <SelectTrigger className="w-full sm:w-auto sm:min-w-56" aria-label={t("Filtrer par action")}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent className="max-h-80">
              {actionFilters.map((f) => (
                <SelectItem key={f.value} value={f.value}>
                  {f.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={result} onValueChange={setResult}>
            <SelectTrigger className="w-full sm:w-auto" aria-label={t("Filtrer par résultat")}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t("Tous les résultats")}</SelectItem>
              <SelectItem value="success">{t("Succès")}</SelectItem>
              <SelectItem value="failure">{t("Échec")}</SelectItem>
            </SelectContent>
          </Select>
          {nodes.length > 1 && (
            <Select value={node} onValueChange={setNode}>
              <SelectTrigger className="w-full sm:w-auto" aria-label={t("Filtrer par nœud")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t("Tous les nœuds")}</SelectItem>
                {nodes.map((n) => (
                  <SelectItem key={n.id} value={n.id ?? ""}>
                    {n.name || n.id}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}
          <div className="col-span-2 grid grid-cols-[auto_1fr] items-center gap-2 text-sm text-muted-foreground sm:flex">
            <label htmlFor="audit-from">{t("Du")}</label>
            <Input id="audit-from" type="date" className="sm:w-auto" max={to || LAST_DAY} value={from} onChange={(e) => setFrom(e.target.value)} />
            <label htmlFor="audit-to">{t("au")}</label>
            <Input id="audit-to" type="date" className="sm:w-auto" min={from || undefined} max={LAST_DAY} value={to} onChange={(e) => setTo(e.target.value)} />
          </div>
        </Filters>
      </div>

      <div className="rounded-lg border">
        <Table stacked>
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead>{t("Date")}</TableHead>
              <TableHead>{t("Acteur")}</TableHead>
              <TableHead>{t("Action")}</TableHead>
              <TableHead>{t("Cible")}</TableHead>
              <TableHead>{t("Adresse IP")}</TableHead>
              <TableHead>{t("Résultat")}</TableHead>
              <TableHead />
            </TableRow>
          </TableHeader>
          <TableBody>
            {audit.isPending ? (
              Array.from({ length: 5 }).map((_, i) => (
                <TableRow key={i}>
                  {Array.from({ length: 7 }).map((__, j) => (
                    <TableCell key={j}>
                      <Skeleton className="h-4 w-full max-w-28" />
                    </TableCell>
                  ))}
                </TableRow>
              ))
            ) : audit.isError && rows.length === 0 ? (
              <TableRow className="hover:bg-transparent">
                <TableCell colSpan={7} className="p-0">
                  <TableError error={audit.error} onRetry={() => void audit.refetch()} retrying={audit.isFetching} />
                </TableCell>
              </TableRow>
            ) : rows.length === 0 ? (
              <TableRow className="hover:bg-transparent">
                <TableCell colSpan={7} className="h-24 text-center text-muted-foreground">
                  {t("Aucune entrée.")}
                </TableCell>
              </TableRow>
            ) : (
              rows.map((e) => <AuditRow key={e.id} entry={e} />)
            )}
            {audit.isFetchNextPageError && (
              <TableRow className="hover:bg-transparent">
                <TableCell colSpan={7} className="p-0">
                  <TableError error={audit.error} />
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>

      <div className="flex items-center justify-between">
        <p className="text-xs text-muted-foreground">
          {tr(`${rows.length} entrée${rows.length > 1 ? "s" : ""}`, `${rows.length} ${rows.length === 1 ? "entry" : "entries"}`)}
        </p>
        {audit.hasNextPage && (
          <Button variant="outline" onClick={() => audit.fetchNextPage()} disabled={audit.isFetchingNextPage}>
            {audit.isFetchingNextPage && <Loader2 className="animate-spin" />}
            {t("Charger plus")}
          </Button>
        )}
      </div>
    </div>
  )
}

function AuditRow({ entry: e }: { entry: AuditEntry }) {
  const hasDetails = e.details && Object.keys(e.details).length > 0
  return (
    <TableRow>
      <TableCell label={t("Date")} className="whitespace-nowrap">{formatDateTime(e.ts)}</TableCell>
      <TableCell label={t("Acteur")} className="font-medium">{serverName(e.actor) || "—"}</TableCell>
      <TableCell label={t("Action")}>
        {e.action && actionLabel[e.action] ? (
          <div className="min-w-0">
            <span className="block">{t(actionLabel[e.action])}</span>
            <span className="block font-mono text-[11px] text-muted-foreground">{e.action}</span>
          </div>
        ) : (
          <span className="font-mono text-xs">{e.action || "—"}</span>
        )}
      </TableCell>
      <TableCell label={t("Cible")} data-empty={e.target ? undefined : ""} className="max-w-48 truncate" title={e.target}>
        {e.target || "—"}
      </TableCell>
      <TableCell label={t("Adresse IP")} data-empty={e.ip ? undefined : ""} className="font-mono text-xs">{e.ip || "—"}</TableCell>
      <TableCell label={t("Résultat")}>
        {e.result === "failure" ? (
          <Badge variant="destructive">{t("Échec")}</Badge>
        ) : (
          <Badge variant="secondary">{t("Succès")}</Badge>
        )}
      </TableCell>
      <TableCell data-empty={hasDetails ? undefined : ""} label={t("Détails")} className="text-right">
        {hasDetails && (
          <Popover>
            <PopoverTrigger asChild>
              <Button variant="ghost" size="icon-sm" aria-label={t("Détails")}>
                <Info />
              </Button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80">
              <pre className="max-h-64 overflow-auto font-mono text-xs whitespace-pre-wrap">
                {JSON.stringify(e.details, translated, 2)}
              </pre>
            </PopoverContent>
          </Popover>
        )}
      </TableCell>
    </TableRow>
  )
}
