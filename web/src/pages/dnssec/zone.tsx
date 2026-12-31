import * as React from "react"
import { Link, useParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import {
  ArrowLeft,
  ChevronDown,
  Circle,
  CircleCheck,
  Download,
  FileKey,
  Globe,
  KeyRound,
  Loader2,
  PenLine,
  PowerOff,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  TriangleAlert,
  Wrench,
} from "lucide-react"
import { toast } from "sonner"
import { api, isApiError, ProblemType } from "@/api/client"
import { dnssecZoneQuery, qk } from "@/api/queries"
import type { DnssecKey, DnssecZone } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { CopyButton } from "@/components/copy-button"
import { EmptyState } from "@/components/empty-state"
import { WriteGuard } from "@/components/read-only"
import { BlockSpinner } from "@/components/spinner"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { usePermissions } from "@/hooks/use-cluster"
import { algorithmLabel, dsAlgorithm, isOldAlgorithm, keyStateClass, keyStateLabel, nsecLabel } from "@/lib/dnssec"
import { downloadText } from "@/lib/download"
import { errorMessage, toastError } from "@/lib/errors"
import { formatDate, formatDateTime, formatRelativeShort } from "@/lib/format"
import { t } from "@/lib/i18n"
import { cn } from "@/lib/utils"
import { DsPendingBadge, SignedBadge } from "./badges"

type Confirm = "zsk" | "ksk" | "disable" | "algorithm" | "algorithm-cancel" | null

export default function DnssecZonePage() {
  const { id = "" } = useParams()
  const qc = useQueryClient()
  const perms = usePermissions()
  const zone = useQuery(dnssecZoneQuery(id))
  const [signing, setSigning] = React.useState(false)
  const [confirm, setConfirm] = React.useState<Confirm>(null)
  const [exporting, setExporting] = React.useState(false)

  const update = (z?: DnssecZone) => {
    if (z) qc.setQueryData(qk.dnssecZone(id), z)
    void qc.invalidateQueries({ queryKey: qk.dnssec })
  }

  const rollover = useMutation({
    mutationFn: (type: "zsk" | "ksk") => api.post("/dnssec/zones/{id}/rollover", { params: { id }, body: { type } }),
    onSuccess: (z, type) => {
      update(z)
      toast.success(
        type === "ksk" ? t("Nouvelle KSK créée. Donnez le nouveau DS à votre registrar.") : t("Changement de ZSK lancé."),
      )
    },
  })
  const dsPublished = useMutation({
    mutationFn: () => api.post("/dnssec/zones/{id}/ds-published", { params: { id } }),
    onSuccess: (z) => {
      update(z)
      toast.success(t("Merci ! L'ancienne clé sera retirée."))
    },
  })
  const algorithm = useMutation({
    mutationFn: () => api.post("/dnssec/zones/{id}/algorithm", { params: { id }, body: { algorithm: 14 } }),
    onSuccess: (z) => {
      update(z)
      toast.success(t("Changement d'algorithme lancé."))
    },
  })
  const cancelAlgorithm = useMutation({
    mutationFn: () => api.delete("/dnssec/zones/{id}/algorithm", { params: { id } }),
    onSuccess: (z) => {
      update(z)
      toast.success(t("Changement d'algorithme annulé."))
    },
  })
  const disable = useMutation({
    mutationFn: () => api.post("/dnssec/zones/{id}/disable", { params: { id } }),
    onSuccess: (z) => {
      update(z)
      toast.success(t("Signature arrêtée."))
    },
  })

  const exportKeys = async () => {
    setExporting(true)
    try {
      // GET text/plain; a step-up problem runs the step-up dialog, then retries (api client).
      const text = await api.get("/dnssec/zones/{id}/export", { params: { id } })
      const name = (zone.data?.name ?? "zone").replace(/\.$/, "")
      downloadText(`${name}.keys.txt`, typeof text === "string" ? text : "")
      toast.success(t("Clés exportées. Gardez ce fichier en lieu sûr : il contient les clés privées."))
    } catch (e) {
      toastError(e, t("Export impossible"))
    } finally {
      setExporting(false)
    }
  }

  if (zone.isPending) return <BlockSpinner />
  // A failed refresh keeps the page (and an open form) as long as the zone is known.
  const notFound = isApiError(zone.error, ProblemType.notFound)
  if (!zone.data || notFound) {
    return (
      <EmptyState
        icon={ShieldCheck}
        title={notFound ? t("Zone introuvable") : t("Erreur")}
        description={notFound ? t("Elle a peut-être été supprimée, ou ce n'est pas une zone directe.") : errorMessage(zone.error)}
        action={
          <Button asChild variant="outline">
            <Link to="/dnssec">
              <ArrowLeft /> {t("Retour")}
            </Link>
          </Button>
        }
      />
    )
  }

  const z = zone.data
  const keys = [...(z.keys ?? [])].sort((a, b) => (a.role === b.role ? (a.createdAt ?? "").localeCompare(b.createdAt ?? "") : a.role === "ksk" ? -1 : 1))
  const canConfig = perms.allowed("config.write")
  const change = z.algorithmChange

  return (
    <>
      <Link
        to="/dnssec"
        className="mb-3 inline-flex items-center gap-1 text-sm text-muted-foreground transition-colors hover:text-foreground"
      >
        <ArrowLeft className="size-4" /> DNSSEC
      </Link>
      <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0 space-y-1.5">
          <h1 className="truncate text-2xl font-semibold tracking-tight">{z.name}</h1>
          <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
            <SignedBadge enabled={z.enabled} />
            {z.enabled && z.dsPending && <DsPendingBadge />}
            {z.enabled && (
              <>
                <span>{algorithmLabel(z.algorithm)}</span>
                {z.nsecMode && (
                  <>
                    <span aria-hidden>·</span>
                    <span>{nsecLabel[z.nsecMode]}</span>
                  </>
                )}
                {z.nextZskRollover && (
                  <>
                    <span aria-hidden>·</span>
                    <span title={formatDateTime(z.nextZskRollover)}>{t("prochaine ZSK {d}", { d: formatRelativeShort(z.nextZskRollover) })}</span>
                  </>
                )}
              </>
            )}
          </div>
        </div>
        <Button asChild variant="outline">
          <Link to={`/dns/zones/${encodeURIComponent(id)}`}>
            <Globe /> {t("Enregistrements")}
          </Link>
        </Button>
      </div>

      {!z.enabled ? (
        <Card className="max-w-2xl" data-testid="not-signed">
          <CardHeader>
            <CardTitle icon={ShieldOff}>{t("Cette zone n'est pas signée")}</CardTitle>
            <CardDescription>
              {t("Leazone crée les clés, signe la zone et la re-signe à chaque changement. Les clés sont copiées (chiffrées) sur l'autre nœud. Vous donnerez ensuite un enregistrement DS à votre registrar.")}
            </CardDescription>
          </CardHeader>
          {canConfig && (
            <CardContent>
              <WriteGuard>
                <Button onClick={() => setSigning(true)}>
                  <PenLine /> {t("Signer la zone")}
                </Button>
              </WriteGuard>
            </CardContent>
          )}
        </Card>
      ) : (
        <div className="space-y-6">
          {change ? (
            <AlgorithmChangeCard change={change} onCancel={canConfig ? () => setConfirm("algorithm-cancel") : undefined} />
          ) : (
            isOldAlgorithm(z.algorithm) && (
              <Alert className="border-warning/50 bg-warning/5" data-testid="old-algorithm">
                <TriangleAlert className="text-warning" />
                <AlertTitle>{t("{alg} n'est plus conseillé", { alg: algorithmLabel(z.algorithm) })}</AlertTitle>
                <AlertDescription className="space-y-3">
                  <p>{t("Le NIST demande d'abandonner les courbes de moins de 384 bits avant la fin de 2027. Leazone peut passer cette zone à ECDSA P-384 sans coupure.")}</p>
                  {canConfig && (
                    <WriteGuard>
                      <Button size="sm" onClick={() => setConfirm("algorithm")}>
                        <ShieldCheck /> {t("Passer à P-384")}
                      </Button>
                    </WriteGuard>
                  )}
                </AlertDescription>
              </Alert>
            )
          )}
          {z.dsPending && (
            <Alert className="border-warning/50 bg-warning/5" data-testid="ds-pending">
              <TriangleAlert className="text-warning" />
              <AlertTitle>{t("Nouveau DS à publier")}</AlertTitle>
              <AlertDescription className="space-y-3">
                <p>
                  {change
                    ? t("Chez votre registrar, remplacez l'ancien DS par le nouveau (algorithme {n}). Attendez qu'il soit en ligne, puis confirmez.", { n: change.to })
                    : t("Une nouvelle KSK attend son DS. Donnez le DS ci-dessous à votre registrar, attendez qu'il soit en ligne, puis confirmez.")}
                </p>
                {canConfig && (
                  <WriteGuard>
                    <Button size="sm" onClick={() => dsPublished.mutate()} disabled={dsPublished.isPending}>
                      {dsPublished.isPending ? <Loader2 className="animate-spin" /> : <CircleCheck />} {t("J'ai publié le DS")}
                    </Button>
                  </WriteGuard>
                )}
              </AlertDescription>
            </Alert>
          )}

          <Card data-testid="ds-card">
            <CardHeader>
              <CardTitle icon={FileKey}>{t("Enregistrement DS")}</CardTitle>
              <CardDescription>
                {t("À donner à votre registrar (bureau d'enregistrement). Tant que le DS n'est pas publié, la zone reste valide mais non sécurisée.")}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {(z.ds ?? []).length === 0 ? (
                <p className="text-sm text-muted-foreground">{t("Pas encore de DS : les clés sont en cours de création.")}</p>
              ) : (
                <ul className="space-y-2">
                  {(z.ds ?? []).map((ds) => (
                    <li key={ds} className="flex items-start gap-2 rounded-lg border bg-muted/30 p-2 pl-3">
                      {change?.step === "ds" && (
                        <Badge variant={dsAlgorithm(ds) === change.to ? "default" : "outline"} className="mt-1 shrink-0">
                          {dsAlgorithm(ds) === change.to ? t("nouveau") : t("ancien")}
                        </Badge>
                      )}
                      <code className="min-w-0 flex-1 py-1.5 font-mono text-xs break-all">{ds}</code>
                      <CopyButton value={ds} iconOnly size="icon-sm" variant="ghost" label={t("Copier le DS")} />
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>

          <Card className="gap-4">
            <CardHeader>
              <CardTitle icon={KeyRound}>{t("Clés")}</CardTitle>
              <CardDescription>
                {t("La KSK signe les clés et correspond au DS. La ZSK signe les enregistrements et change toute seule régulièrement.")}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <KeysTable keys={keys} />
            </CardContent>
          </Card>

          <Card className="gap-4">
            <CardHeader>
              <CardTitle icon={Wrench}>{t("Actions")}</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              {canConfig && (
                <WriteGuard className="flex-wrap gap-2">
                  <Button variant="outline" onClick={() => setConfirm("zsk")} disabled={!!change}>
                    <RefreshCw /> {t("Changer la ZSK")}
                  </Button>
                  <Button variant="outline" onClick={() => setConfirm("ksk")} disabled={z.dsPending || !!change}>
                    <KeyRound /> {t("Changer la KSK")}
                  </Button>
                </WriteGuard>
              )}
              {perms.allowed("admin") && (
                <Button variant="outline" onClick={exportKeys} disabled={exporting}>
                  {exporting ? <Loader2 className="animate-spin" /> : <Download />} {t("Exporter les clés")}
                </Button>
              )}
              {canConfig && (
                <WriteGuard>
                  <Button variant="outline" className="text-destructive hover:text-destructive" onClick={() => setConfirm("disable")}>
                    <PowerOff /> {t("Arrêter la signature")}
                  </Button>
                </WriteGuard>
              )}
              {!canConfig && !perms.allowed("admin") && (
                <p className="text-sm text-muted-foreground">{t("Seul un administrateur peut changer les clés.")}</p>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      <SignDialog zone={z} open={signing} onOpenChange={setSigning} onSigned={update} />
      <ConfirmDialog
        open={confirm === "zsk"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={t("Changer la ZSK maintenant ?")}
        description={t("Une nouvelle clé de signature est publiée puis prend le relais. Rien à faire chez le registrar. Ce changement est aussi fait automatiquement.")}
        confirmLabel={t("Changer la ZSK")}
        onConfirm={() => rollover.mutateAsync("zsk")}
      />
      <ConfirmDialog
        open={confirm === "ksk"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={t("Changer la KSK ?")}
        description={t("Une nouvelle KSK est créée, avec un nouveau DS. Vous devrez donner ce nouveau DS à votre registrar, puis cliquer sur « J'ai publié le DS ». L'ancienne clé reste active jusque-là.")}
        confirmLabel={t("Changer la KSK")}
        onConfirm={() => rollover.mutateAsync("ksk")}
      />
      <ConfirmDialog
        open={confirm === "algorithm"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={t("Passer {name} à ECDSA P-384 ?", { name: z.name ?? "" })}
        description={t("La zone reste valide pendant tout le changement. Leazone signe d'abord avec les deux algorithmes, puis publie les nouvelles clés. Il vous demandera ensuite de remplacer le DS chez votre registrar : vérifiez qu'il accepte l'algorithme 14.")}
        confirmLabel={t("Passer à P-384")}
        onConfirm={() => algorithm.mutateAsync()}
      />
      <ConfirmDialog
        open={confirm === "algorithm-cancel"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={t("Annuler le changement d'algorithme ?")}
        description={t("Les nouvelles clés sont supprimées et la zone garde l'ancien algorithme. Si vous avez déjà donné le nouveau DS à votre registrar, n'annulez pas : la zone deviendrait injoignable pour les résolveurs qui valident.")}
        confirmLabel={t("Annuler le changement")}
        destructive
        onConfirm={() => cancelAlgorithm.mutateAsync()}
      />
      <ConfirmDialog
        open={confirm === "disable"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={t("Arrêter la signature de {name} ?", { name: z.name ?? "" })}
        description={t("Retirez d'abord le DS chez le registrar, sinon la zone devient injoignable pour les résolveurs qui valident.")}
        confirmLabel={t("Arrêter la signature")}
        destructive
        onConfirm={() => disable.mutateAsync()}
      />
    </>
  )
}

type Change = NonNullable<DnssecZone["algorithmChange"]>

const changeSteps: { step: Change["step"]; label: string }[] = [
  { step: "signing", label: t("Signature avec les deux algorithmes") },
  { step: "published", label: t("Publication des nouvelles clés") },
  { step: "ds", label: t("Remplacement du DS chez votre registrar") },
  { step: "cleanup", label: t("Retrait des anciennes clés") },
]

function AlgorithmChangeCard({ change, onCancel }: { change: Change; onCancel?: () => void }) {
  const current = changeSteps.findIndex((s) => s.step === change.step)
  return (
    <Card data-testid="algorithm-change">
      <CardHeader>
        <CardTitle icon={RefreshCw}>{t("Passage de {from} à {to}", { from: algorithmLabel(change.from), to: algorithmLabel(change.to) })}</CardTitle>
        <CardDescription>
          {t("La zone reste valide à chaque étape. Les attentes laissent aux résolveurs le temps d'oublier l'état précédent.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <ol className="space-y-2 text-sm">
          {changeSteps.map((s, i) => (
            <li key={s.step} aria-current={i === current ? "step" : undefined} className={cn("flex items-start gap-2", i > current && "text-muted-foreground")}>
              {i < current ? (
                <CircleCheck className="mt-0.5 size-4 shrink-0 text-success" aria-label={t("Fait")} />
              ) : i > current ? (
                <Circle className="mt-0.5 size-4 shrink-0" aria-hidden />
              ) : change.step === "ds" ? (
                <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warning" aria-label={t("À faire")} />
              ) : (
                <Loader2 className="mt-0.5 size-4 shrink-0 animate-spin text-brand" aria-label={t("En cours")} />
              )}
              <span className={cn("min-w-0", i === current && "font-medium")}>
                {s.label}
                {i === current && change.until && (
                  <span className="font-normal text-muted-foreground" title={formatDateTime(change.until)}>
                    {" "}
                    ({t("fin {d}", { d: formatRelativeShort(change.until) })})
                  </span>
                )}
              </span>
            </li>
          ))}
        </ol>
        {onCancel && change.step !== "cleanup" && (
          <WriteGuard>
            <Button variant="outline" size="sm" onClick={onCancel}>
              {t("Annuler le changement")}
            </Button>
          </WriteGuard>
        )}
      </CardContent>
    </Card>
  )
}

function KeysTable({ keys }: { keys: DnssecKey[] }) {
  const [open, setOpen] = React.useState<string | null>(null)
  if (keys.length === 0) return <p className="text-sm text-muted-foreground">{t("Aucune clé.")}</p>
  return (
    <div className="rounded-lg border">
      <Table stacked>
        <TableHeader>
          <TableRow className="hover:bg-transparent">
            <TableHead className="text-xs text-muted-foreground">{t("Rôle")}</TableHead>
            <TableHead className="text-xs text-muted-foreground">Tag</TableHead>
            <TableHead className="text-xs text-muted-foreground">{t("Algorithme")}</TableHead>
            <TableHead className="text-xs text-muted-foreground">{t("État")}</TableHead>
            <TableHead className="text-xs text-muted-foreground">{t("Créée")}</TableHead>
            <TableHead className="text-xs text-muted-foreground">{t("Active depuis")}</TableHead>
            <TableHead className="text-xs text-muted-foreground">{t("Retrait")}</TableHead>
            <TableHead className="w-0" />
          </TableRow>
        </TableHeader>
        <TableBody>
          {keys.map((k) => {
            const id = k.id ?? `${k.role}-${k.keyTag}`
            const expanded = open === id
            return (
              <React.Fragment key={id}>
                <TableRow className={cn(k.state === "retired" && "text-muted-foreground")} data-testid={`key-${k.keyTag}`}>
                  <TableCell label={t("Rôle")}>
                    <Badge variant={k.role === "ksk" ? "default" : "secondary"}>{k.role === "ksk" ? "KSK" : "ZSK"}</Badge>
                  </TableCell>
                  <TableCell label="Tag" className="font-mono tabular-nums">{k.keyTag ?? "—"}</TableCell>
                  <TableCell label={t("Algorithme")} className="whitespace-nowrap">{algorithmLabel(k.algorithm)}</TableCell>
                  <TableCell label={t("État")}>
                    {k.state && (
                      <Badge variant="outline" className={keyStateClass[k.state]}>
                        {keyStateLabel[k.state]}
                      </Badge>
                    )}
                  </TableCell>
                  <TableCell label={t("Créée")} className="whitespace-nowrap" title={formatDateTime(k.createdAt)}>
                    {formatDate(k.createdAt)}
                  </TableCell>
                  <TableCell label={t("Active depuis")} data-empty={k.activeAt ? undefined : ""} className="whitespace-nowrap" title={k.activeAt ? formatDateTime(k.activeAt) : undefined}>
                    {k.activeAt ? formatDate(k.activeAt) : "—"}
                  </TableCell>
                  <TableCell label={t("Retrait")} data-empty={k.retireAt ? undefined : ""} className="whitespace-nowrap" title={k.retireAt ? formatDateTime(k.retireAt) : undefined}>
                    {k.retireAt ? formatRelativeShort(k.retireAt) : "—"}
                  </TableCell>
                  <TableCell className="text-right">
                    {k.dnskey && (
                      <Button
                        variant="ghost"
                        size="sm"
                        aria-expanded={expanded}
                        onClick={() => setOpen(expanded ? null : id)}
                        className="whitespace-nowrap"
                      >
                        DNSKEY <ChevronDown className={cn("transition-transform", expanded && "rotate-180")} />
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
                {expanded && k.dnskey && (
                  <TableRow className="hover:bg-transparent">
                    <TableCell colSpan={8} className="bg-muted/30">
                      <div className="flex items-start gap-2">
                        <code className="min-w-0 flex-1 font-mono text-xs break-all whitespace-pre-wrap">{k.dnskey}</code>
                        <CopyButton value={k.dnskey} iconOnly size="icon-sm" variant="ghost" label={t("Copier la DNSKEY")} />
                      </div>
                    </TableCell>
                  </TableRow>
                )}
              </React.Fragment>
            )
          })}
        </TableBody>
      </Table>
    </div>
  )
}

function Choice({ value, id, label, help }: { value: string; id: string; label: string; help: string }) {
  return (
    <div className="flex items-start gap-3">
      <RadioGroupItem value={value} id={id} className="mt-0.5" />
      <Label htmlFor={id} className="flex flex-col items-start gap-0.5 font-normal">
        <span className="font-medium">{label}</span>
        <span className="text-xs text-muted-foreground">{help}</span>
      </Label>
    </div>
  )
}

function SignDialog({
  zone,
  open,
  onOpenChange,
  onSigned,
}: {
  zone: DnssecZone
  open: boolean
  onOpenChange: (o: boolean) => void
  onSigned: (z?: DnssecZone) => void
}) {
  const [algorithm, setAlgorithm] = React.useState<"14" | "13" | "15">("14")
  const [nsecMode, setNsecMode] = React.useState<"nsec3" | "nsec">("nsec3")
  const enable = useMutation({
    mutationFn: () =>
      api.post("/dnssec/zones/{id}/enable", {
        params: { id: zone.zoneId ?? "" },
        body: { algorithm: Number(algorithm) as 14 | 13 | 15, nsecMode },
      }),
    onSuccess: (z) => {
      onSigned(z)
      toast.success(t("Zone signée. Donnez maintenant le DS à votre registrar."))
      onOpenChange(false)
    },
  })

  React.useEffect(() => {
    if (open) {
      setAlgorithm("14")
      setNsecMode("nsec3")
      enable.reset()
    }
    // Reset only when the dialog opens.
  }, [open])

  return (
    <Dialog open={open} onOpenChange={(o) => !enable.isPending && onOpenChange(o)}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("Signer {name}", { name: zone.name ?? "" })}</DialogTitle>
          <DialogDescription>{t("Les valeurs recommandées conviennent dans presque tous les cas.")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-5">
          <div className="space-y-3">
            <p className="text-sm font-medium">{t("Algorithme")}</p>
            <RadioGroup value={algorithm} onValueChange={(v) => setAlgorithm(v as "14" | "13" | "15")}>
              <Choice value="14" id="alg-14" label={t("ECDSA P-384 (recommandé)")} help={t("Le plus sûr des trois. Les réponses sont un peu plus grosses.")} />
              <Choice value="13" id="alg-13" label="ECDSA P-256" help={t("Seulement si votre registrar refuse P-384 : à abandonner avant la fin de 2027.")} />
              <Choice value="15" id="alg-15" label="Ed25519" help={t("Compact, mais à abandonner avant la fin de 2027, et pas compris partout.")} />
            </RadioGroup>
          </div>
          <div className="space-y-3">
            <p className="text-sm font-medium">{t("Preuve d'absence d'un nom")}</p>
            <RadioGroup value={nsecMode} onValueChange={(v) => setNsecMode(v as "nsec3" | "nsec")}>
              <Choice value="nsec3" id="nsec3" label={t("NSEC3 (recommandé)")} help={t("Cache la liste des noms de la zone.")} />
              <Choice value="nsec" id="nsec" label="NSEC" help={t("Plus simple, mais permet de lister tous les noms de la zone.")} />
            </RadioGroup>
          </div>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={enable.isPending}>
            {t("Annuler")}
          </Button>
          <Button onClick={() => enable.mutate()} disabled={enable.isPending}>
            {enable.isPending ? <Loader2 className="animate-spin" /> : <ShieldCheck />} {t("Signer la zone")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
