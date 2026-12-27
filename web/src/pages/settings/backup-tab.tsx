import * as React from "react"
import { useSearchParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Archive, Download, FileCheck2, FileUp, HardDrive, Loader2, RotateCcw, TriangleAlert } from "lucide-react"
import { toast } from "sonner"
import { api, requestFile } from "@/api/client"
import { backupsQuery, generalSettingsQuery, qk } from "@/api/queries"
import type { RestoreResult } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { CopyButton } from "@/components/copy-button"
import { Field, FormError, LoadError } from "@/components/form-field"
import { WriteGuard } from "@/components/read-only"
import { useUnsavedChanges } from "@/components/unsaved-changes"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Skeleton } from "@/components/ui/skeleton"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { usePermissions } from "@/hooks/use-cluster"
import { downloadBlob } from "@/lib/download"
import { fieldError, formError, toastError } from "@/lib/errors"
import { formatDateTime } from "@/lib/format"
import { t, tr } from "@/lib/i18n"
import { fmtInt, formatSize } from "@/lib/logs"
import { cn } from "@/lib/utils"
import { HistoryCard } from "./history-card"
import { BackupDestinationsCard, RemoteBackupPicker } from "./backup-destinations"

const MIN_PASSWORD = 12
const MAX_FILE = 32 * 1024 * 1024
// umask: the archive holds the master key, only its owner may read it. A file
// of an earlier copy would keep its permissions: removed first.
const DATA_BACKUP_CMD =
  "docker run --rm -v leazone_leazone-data:/d:ro -v \"$PWD\":/b alpine sh -c 'umask 077; rm -f /b/leazone-data.tgz; tar czf /b/leazone-data.tgz -C /d .'"

export function BackupTab() {
  return (
    <div className="space-y-6">
      <DownloadCard />
      <RestoreCard />
      <AutoBackupsCard />
      <BackupDestinationsCard />
      <HistoryCard />
      <DataVolumeCard />
    </div>
  )
}

/** Rough strength of a password, for a hint only (the server checks the length). */
function strength(pw: string): { label: string; tone: "bad" | "weak" | "ok" | "good"; score: number } {
  if (pw.length < MIN_PASSWORD) return { label: t("trop court ({n}/{min} caractères)", { n: pw.length, min: MIN_PASSWORD }), tone: "bad", score: 0 }
  let score = 1
  if (pw.length >= 16) score++
  if (pw.length >= 20) score++
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length
  if (classes >= 3) score++
  if (/^(.)\1+$/.test(pw) || /^(?:0123|1234|abcd|azer|qwer|password|motdepasse)/i.test(pw)) score = 1
  if (score <= 1) return { label: t("faible : allongez-le ou mélangez lettres, chiffres et signes"), tone: "weak", score }
  if (score === 2) return { label: tr("correct", "fair"), tone: "ok", score }
  return { label: tr("solide", "strong"), tone: "good", score: Math.min(score, 4) }
}

function StrengthHint({ password }: { password: string }) {
  if (!password) return <span>{t("Au moins {n} caractères. Une phrase de plusieurs mots est idéale.", { n: MIN_PASSWORD })}</span>
  const s = strength(password)
  const color = { bad: "bg-destructive", weak: "bg-warning", ok: "bg-brand", good: "bg-success" }[s.tone]
  return (
    <span className="flex items-center gap-2" data-testid="password-strength">
      <span className="flex gap-0.5" aria-hidden>
        {[1, 2, 3, 4].map((i) => (
          <span key={i} className={cn("h-1 w-5 rounded-full", i <= Math.max(1, s.score) ? color : "bg-muted")} />
        ))}
      </span>
      <span>{t("Force : {s}", { s: s.label })}</span>
    </span>
  )
}

function DownloadCard() {
  const [params, setParams] = useSearchParams()
  const inputRef = React.useRef<HTMLInputElement>(null)
  const cardRef = React.useRef<HTMLDivElement>(null)
  const [password, setPassword] = React.useState("")
  const [confirm, setConfirm] = React.useState("")
  const [local, setLocal] = React.useState<Record<string, string>>({})

  // ⌘K "Télécharger une sauvegarde" lands here with ?download=1.
  React.useEffect(() => {
    if (params.get("download") !== "1") return
    cardRef.current?.scrollIntoView({ block: "start" })
    inputRef.current?.focus()
    setParams(
      (p) => {
        const n = new URLSearchParams(p)
        n.delete("download")
        return n
      },
      { replace: true },
    )
  }, [params, setParams])

  const backup = useMutation({
    mutationFn: (pw: string) => requestFile("post", "/backup", { body: { password: pw } }),
    meta: { silent: true },
    onSuccess: ({ blob, filename }) => {
      const stamp = new Date().toISOString().slice(0, 16).replace(/[-:]/g, "").replace("T", "-")
      downloadBlob(filename || `leazone-backup-${stamp}.yaml`, blob)
      setPassword("")
      setConfirm("")
      toast.success(t("Sauvegarde téléchargée."), { description: t("Gardez le mot de passe en lieu sûr : sans lui, le fichier ne peut pas être restauré.") })
    },
  })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const errs: Record<string, string> = {}
    if (password.length < MIN_PASSWORD) errs.password = t("Au moins {n} caractères.", { n: MIN_PASSWORD })
    else if (confirm !== password) errs.confirm = t("Les deux mots de passe ne sont pas identiques.")
    setLocal(errs)
    if (Object.keys(errs).length === 0) backup.mutate(password)
  }

  return (
    <form onSubmit={submit} noValidate>
      <Card ref={cardRef} data-testid="backup-card">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Download className="size-5 text-muted-foreground" /> {t("Télécharger une sauvegarde")}
          </CardTitle>
          <CardDescription>
            {t("Toute la configuration dans un fichier, chiffré avec votre mot de passe : seuls la date, le nœud et la version y restent lisibles. Sans ce mot de passe, le fichier ne peut pas être restauré.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-4 sm:grid-cols-2">
          <Field
            label={t("Mot de passe de la sauvegarde")}
            htmlFor="bk-password"
            help={<StrengthHint password={password} />}
            error={local.password ?? fieldError(backup.error, "password")}
          >
            <Input
              ref={inputRef}
              id="bk-password"
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => {
                setPassword(e.target.value)
                setLocal({})
              }}
            />
          </Field>
          <Field label={t("Confirmation")} htmlFor="bk-confirm" error={local.confirm}>
            <Input
              id="bk-confirm"
              type="password"
              autoComplete="new-password"
              value={confirm}
              onChange={(e) => {
                setConfirm(e.target.value)
                setLocal({})
              }}
            />
          </Field>
          {formError(backup.error, ["password"]) && (
            <div className="sm:col-span-2">
              <FormError message={formError(backup.error, ["password"])} />
            </div>
          )}
        </CardContent>
        <CardFooter className="justify-end">
          <Button type="submit" disabled={backup.isPending}>
            {backup.isPending ? <Loader2 className="animate-spin" /> : <Download />}
            {t("Télécharger")}
          </Button>
        </CardFooter>
      </Card>
    </form>
  )
}

/** Names of the tables of a backup (unknown ones keep their name). */
const tableLabels: [string, string][] = [
  ["users", t("utilisateurs")],
  ["webauthn_credentials", t("passkeys")],
  ["totp", "TOTP"],
  ["recovery_codes", t("codes de secours")],
  ["sso_links", t("liaisons SSO")],
  ["sso_refusals", t("identités SSO sans compte")],
  ["api_tokens", t("jetons d'API")],
  ["zones", t("zones")],
  ["secondary_zones", t("zones secondaires")],
  ["records", t("enregistrements")],
  ["forwarders", t("redirecteurs")],
  ["dhcp_scopes", t("étendues")],
  ["dhcp_reservations", t("réservations")],
  ["dhcp6_scopes", t("étendues IPv6")],
  ["dhcp6_reservations", t("réservations IPv6")],
  ["dns_views", t("vues DNS")],
  ["devices", t("appareils nommés")],
  ["dhcp_leases", t("baux")],
  ["vlans", tr("VLAN", "VLANs")],
  ["interface_settings", t("interfaces")],
  ["block_lists", t("listes de blocage")],
  ["block_rules", t("règles de blocage")],
  ["block_policies", t("où bloquer")],
  ["dnssec_keys", t("clés DNSSEC")],
  ["tsig_keys", t("clés TSIG")],
  ["certificates", t("certificats")],
  ["settings", t("réglages")],
  ["audit_log", t("journal d'audit")],
]
const labelOf = new Map(tableLabels)
const orderOf = new Map(tableLabels.map(([k], i) => [k, i]))

function sortedTables(tables?: Record<string, number>) {
  return Object.entries(tables ?? {}).sort(
    ([a], [b]) => (orderOf.get(a) ?? 999) - (orderOf.get(b) ?? 999) || a.localeCompare(b),
  )
}

const keptLabel = { password: t("mot de passe"), disabled: t("compte désactivé"), role: t("rôle"), factors: t("seconds facteurs") }

/** Settings a restore never replaces on the installation of the backup. */
const keptSettings: Record<string, string> = {
  sso: t("connexion SSO"),
  security: t("sécurité"),
  general: t("général (adresse publique, proxys de confiance, mot de passe des sauvegardes)"),
  backup_destinations: t("destinations des sauvegardes"),
}

/** What a restore changes in the backup: no access removed since comes back. */
function restoreNotes(r: RestoreResult): string[] {
  const out: string[] = []
  for (const u of r.users ?? []) {
    if (u.disabled) out.push(t("Compte {user} : supprimé depuis, il revient désactivé et sans jeton d'API.", { user: u.username ?? "" }))
    else if (u.kept?.length) out.push(t("Compte {user} : valeur actuelle gardée ({list}).", { user: u.username ?? "", list: u.kept.map((k) => keptLabel[k]).join(", ") }))
  }
  for (const k of r.tsigKeys ?? []) out.push(t("Clé TSIG {name} : supprimée depuis, elle ne revient pas.", { name: k }))
  for (const k of r.tsigScopes ?? []) out.push(t("Clé TSIG {name} : droits actuels gardés.", { name: k }))
  if (r.settings?.length) out.push(t("Réglages actuels gardés : {list}.", { list: r.settings.map((k) => keptSettings[k] ?? k).join(", ") }))
  if (r.transfers?.length) out.push(t("Droits de copie de zones : actuels gardés, aucun pour une zone supprimée depuis ({list}).", { list: r.transfers.join(", ") }))
  return out
}

/** What the administrator should look at before a restore. */
function restoreWarnings(r: RestoreResult): string[] {
  const out: string[] = []
  if (r.oldFormat) out.push(t("Ancien format de sauvegarde : son contenu, sa date, son nœud et sa version ont pu être modifiés. Après la restauration, vérifiez les comptes."))
  return out
}

/** A file of Leazone 1.7.1 or before: its header, in clear, comes first. */
const isOldFormat = (content: string) => /^format:\s*["']?leazone-backup\/1["']?\s*$/m.test(content.slice(0, 4096))

function RestoreCard() {
  const qc = useQueryClient()
  const perms = usePermissions()
  const fileRef = React.useRef<HTMLInputElement>(null)
  const [file, setFile] = React.useState<{ name: string; size: number; content: string } | null>(null)
  const [fileError, setFileError] = React.useState("")
  const [password, setPassword] = React.useState("")
  const [confirming, setConfirming] = React.useState(false)
  const [acceptOldFormat, setAcceptOldFormat] = React.useState(false)
  const [keepTokens, setKeepTokens] = React.useState(false)

  const check = useMutation({
    mutationFn: (v: { content: string; password: string; acceptOldFormat: boolean }) => api.post("/restore", { body: { ...v, dryRun: true } }),
    meta: { silent: true },
  })
  // Read from the mutation, not copied to a state: after check.reset() (other
  // file, other password), the answer of an earlier check is ignored.
  const checked: RestoreResult | null = check.isSuccess ? (check.data ?? {}) : null
  const restore = useMutation({
    mutationFn: (v: { content: string; password: string; acceptOldFormat: boolean; keepTokens: boolean }) =>
      api.post("/restore", { body: { ...v, dryRun: false } }),
    meta: { silent: true },
    onSuccess: () => {
      toast.success(t("Configuration restaurée."), {
        description: t("Toutes les sessions ont été fermées : reconnectez-vous."),
      })
      setFile(null)
      setPassword("")
      check.reset()
      if (fileRef.current) fileRef.current.value = ""
      // Everything may have changed: reload every query.
      void qc.invalidateQueries()
    },
    // The error is written in the form, which the confirmation hides.
    onError: () => setConfirming(false),
  })

  const reset = () => {
    check.reset()
    restore.reset()
    setKeepTokens(false)
  }
  // Another file: accepted or not again.
  const pick = (f: typeof file) => {
    setAcceptOldFormat(false)
    setFile(f)
  }

  const onFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    reset()
    setFileError("")
    // Not the previous file while the new one is read.
    pick(null)
    const f = e.target.files?.[0]
    if (!f) return
    if (f.size > MAX_FILE) {
      setFileError(t("Fichier trop gros (32 Mo au plus)."))
      return
    }
    pick({ name: f.name, size: f.size, content: await f.text() })
  }

  const submitCheck = (e: React.FormEvent) => {
    e.preventDefault()
    if (!file) return setFileError(t("Choisissez un fichier de sauvegarde."))
    if (!password) return
    check.mutate({ content: file.content, password, acceptOldFormat })
  }

  const err = check.error ?? restore.error
  const formatError = fieldError(err, "acceptOldFormat")
  const oldFormat = !!file && (isOldFormat(file.content) || !!formatError || acceptOldFormat)
  const tokens = checked?.revokedTokens ?? []
  const tables = sortedTables(checked?.tables)
  const notes = checked ? restoreNotes(checked) : []
  const warnings = checked ? restoreWarnings(checked) : []

  const body = (
    <form onSubmit={submitCheck} noValidate className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t("Fichier de sauvegarde (.yaml)")} htmlFor="rs-file" error={fileError}>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" variant="outline" onClick={() => fileRef.current?.click()}>
              <FileUp /> {t("Choisir…")}
            </Button>
            <RemoteBackupPicker
              onPick={(f) => {
                reset()
                setFileError("")
                pick(f)
                if (fileRef.current) fileRef.current.value = ""
              }}
            />
            <span className="min-w-0 truncate text-sm text-muted-foreground" data-testid="restore-file">
              {file ? `${file.name} (${formatSize(file.size)})` : t("Aucun fichier")}
            </span>
            <input
              ref={fileRef}
              id="rs-file"
              type="file"
              accept=".yaml,.yml,application/yaml,text/yaml"
              className="sr-only"
              onChange={onFile}
              tabIndex={-1}
            />
          </div>
        </Field>
        <Field label={t("Mot de passe de la sauvegarde")} htmlFor="rs-password" error={fieldError(err, "password")}>
          <Input
            id="rs-password"
            type="password"
            autoComplete="off"
            value={password}
            onChange={(e) => {
              setPassword(e.target.value)
              reset()
            }}
          />
        </Field>
      </div>
      {oldFormat && (
        <div className="space-y-2 rounded-lg border border-warning/50 p-3 text-sm" data-testid="restore-old-format">
          <p className="flex items-start gap-1.5">
            <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warning" />
            {t("Fichier de l'ancien format (Leazone 1.7.1 ou avant). Quelqu'un qui a déjà eu une sauvegarde de cette installation et son mot de passe a pu en modifier le contenu, par exemple le mot de passe d'un compte, sans que cela se voie. Leazone 1.8 et suivants n'écrivent plus ce format : une copie récente qui l'a encore est suspecte.")}
          </p>
          <label className="flex items-start gap-2">
            <Checkbox
              className="mt-0.5"
              checked={acceptOldFormat}
              onCheckedChange={(v) => {
                reset()
                setAcceptOldFormat(v === true)
              }}
            />
            {t("Je suis sûr de la provenance de ce fichier : accepter l'ancien format pour cette restauration")}
          </label>
          {formatError && <p className="text-destructive">{t("Cochez la case pour utiliser ce fichier.")}</p>}
        </div>
      )}
      <FormError message={formError(err, ["password", "acceptOldFormat"])} />

      {checked ? (
        <div className="space-y-3 rounded-lg border bg-muted/30 p-4" data-testid="restore-summary">
          <p className="flex items-center gap-2 text-sm font-medium">
            <FileCheck2 className="size-4 text-success" /> {t("Fichier valide, mot de passe correct.")}
          </p>
          <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-3">
            <div>
              <dt className="text-xs text-muted-foreground">{t("Faite le")}</dt>
              <dd>{formatDateTime(checked.createdAt)}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">{t("Version")}</dt>
              <dd>{checked.version || "—"}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">{t("Nœud")}</dt>
              <dd>{checked.node || "—"}</dd>
            </div>
          </dl>
          {tables.length > 0 && (
            <ul className="grid grid-cols-2 gap-x-6 gap-y-0.5 text-sm sm:grid-cols-3">
              {tables.map(([k, n]) => (
                <li key={k} className="flex justify-between gap-2">
                  <span className="truncate text-muted-foreground" title={k}>
                    {labelOf.get(k) ?? k}
                  </span>
                  <span className="tabular-nums">{fmtInt.format(n)}</span>
                </li>
              ))}
            </ul>
          )}
          {notes.length > 0 && (
            <div className="text-sm" data-testid="restore-notes">
              <p className="font-medium">{t("Ce qui ne sera pas restauré tel quel")}</p>
              <ul className="list-disc pl-5 text-muted-foreground">
                {notes.map((n) => (
                  <li key={n} className="break-words">
                    {n}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {warnings.length > 0 && (
            <div className="text-sm" data-testid="restore-warnings">
              <p className="flex items-center gap-1.5 font-medium">
                <TriangleAlert className="size-4 shrink-0" /> {t("À vérifier")}
              </p>
              <ul className="list-disc pl-5 text-muted-foreground">
                {warnings.map((n) => (
                  <li key={n} className="break-words">
                    {n}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {tokens.length > 0 && (
            <div className="space-y-2 text-sm" data-testid="restore-tokens">
              <p>
                {t("Cette sauvegarde vient d'une autre installation : ses jetons d'API sont révoqués, car Leazone ne peut pas savoir s'ils l'ont été depuis. Créez-en de nouveaux après la restauration : {list}.", {
                  list: tokens.map((k) => `${k.name} (${k.username})`).join(", "),
                })}
              </p>
              <label className="flex items-start gap-2">
                <Checkbox className="mt-0.5" checked={keepTokens} onCheckedChange={(v) => setKeepTokens(v === true)} />
                {t("Garder ces jetons actifs (ceux révoqués depuis la sauvegarde fonctionneront à nouveau)")}
              </label>
            </div>
          )}
          <div className="flex flex-wrap justify-end gap-2 pt-1">
            <Button type="button" variant="outline" onClick={reset}>
              {t("Annuler")}
            </Button>
            <Button type="button" variant="destructive" onClick={() => setConfirming(true)}>
              <RotateCcw /> {t("Remplacer toute la configuration…")}
            </Button>
          </div>
        </div>
      ) : (
        <div className="flex justify-end">
          <Button type="submit" variant="outline" disabled={check.isPending || !file || !password}>
            {check.isPending ? <Loader2 className="animate-spin" /> : <FileCheck2 />}
            {t("Vérifier le fichier")}
          </Button>
        </div>
      )}
    </form>
  )

  return (
    <Card data-testid="restore-card">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <RotateCcw className="size-5 text-muted-foreground" /> {t("Restaurer")}
        </CardTitle>
        <CardDescription>
          {t("Remplace toute la configuration par celle du fichier et ferme toutes les sessions. Sur l'installation d'où vient la sauvegarde, les accès retirés depuis ne reviennent pas ; passkeys, TOTP et réglages d'accès actuels sont gardés. Sur une autre, les jetons d'API de la sauvegarde sont révoqués, sauf si vous les gardez. Le fichier est d'abord vérifié, rien n'est changé avant votre confirmation.")}
        </CardDescription>
      </CardHeader>
      <CardContent>{perms.can("admin") ? body : <WriteGuard block>{body}</WriteGuard>}</CardContent>
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title={t("Remplacer toute la configuration ?")}
        description={
          checked?.createdAt
            ? t("Zones, enregistrements, étendues, réservations, redirecteurs, utilisateurs et réglages actuels sont remplacés par ceux de la sauvegarde du {d}. Cette action ne peut pas être annulée : téléchargez d'abord une sauvegarde de la configuration actuelle si besoin.", { d: formatDateTime(checked.createdAt) })
            : t("Zones, enregistrements, étendues, réservations, redirecteurs, utilisateurs et réglages actuels sont remplacés par ceux de la sauvegarde. Cette action ne peut pas être annulée : téléchargez d'abord une sauvegarde de la configuration actuelle si besoin.")
        }
        confirmLabel={t("Remplacer toute la configuration")}
        destructive
        onConfirm={() => (file ? restore.mutateAsync({ content: file.content, password, acceptOldFormat, keepTokens }) : undefined)}
      />
    </Card>
  )
}

function AutoBackupsCard() {
  const list = useQuery(backupsQuery)
  const [busy, setBusy] = React.useState("")
  const download = async (name: string) => {
    setBusy(name)
    try {
      const { blob, filename } = await requestFile("get", "/backups/{name}", { params: { name } })
      downloadBlob(filename || name, blob)
    } catch (e) {
      toastError(e, t("Téléchargement impossible"))
    } finally {
      setBusy("")
    }
  }
  const items = [...(list.data?.items ?? [])].sort((a, b) => (b.createdAt ?? "").localeCompare(a.createdAt ?? ""))

  return (
    <Card data-testid="auto-backups">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Archive className="size-5 text-muted-foreground" /> {t("Sauvegardes automatiques")}
        </CardTitle>
        <CardDescription>{t("Une sauvegarde par jour dans /data/backups sur ce nœud, les 7 dernières sont gardées.")}</CardDescription>
      </CardHeader>
      <CardContent>
        {list.isPending ? (
          <Skeleton className="h-16 w-full" />
        ) : list.isLoadingError ? (
          <LoadError error={list.error} onRetry={() => void list.refetch()} retrying={list.isFetching} />
        ) : !list.data?.enabled ? (
          <p className="text-sm text-muted-foreground" data-testid="auto-backups-off">
            {t("Désactivées. Activez-les ci-dessous.")}
          </p>
        ) : items.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("Aucune sauvegarde pour l'instant : la première sera faite dans la journée.")}</p>
        ) : (
          <div className="rounded-lg border">
            <Table stacked>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{t("Fichier")}</TableHead>
                  <TableHead>{t("Date")}</TableHead>
                  <TableHead className="text-right">{t("Taille")}</TableHead>
                  <TableHead>
                    <span className="sr-only">{t("Télécharger")}</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((b) => (
                  <TableRow key={b.name}>
                    <TableCell label={t("Fichier")} className="font-mono text-xs">{b.name}</TableCell>
                    <TableCell label={t("Date")} className="whitespace-nowrap">{formatDateTime(b.createdAt)}</TableCell>
                    <TableCell label={t("Taille")} className="text-right tabular-nums">{formatSize(b.size)}</TableCell>
                    <TableCell label={t("Télécharger")} className="text-right">
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        aria-label={t("Télécharger {name}", { name: b.name ?? "" })}
                        onClick={() => download(b.name ?? "")}
                        disabled={!!busy}
                      >
                        {busy === b.name ? <Loader2 className="animate-spin" /> : <Download />}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
        <div className="mt-6 border-t pt-6">
          <AutoBackupSettings />
        </div>
      </CardContent>
    </Card>
  )
}

/** Turns the daily backups on or off and sets their password (shared by the nodes). */
function AutoBackupSettings() {
  const qc = useQueryClient()
  const settings = useQuery(generalSettingsQuery)
  const [enabled, setEnabled] = React.useState<boolean | null>(null)
  const [password, setPassword] = React.useState("")
  const [confirm, setConfirm] = React.useState("")
  const [errors, setErrors] = React.useState<Record<string, string>>({})
  const save = useMutation({
    mutationFn: (body: { autoBackup: boolean; backupPassword?: string }) => api.put("/settings/general", { body }),
    meta: { silent: true },
    onSuccess: (s) => {
      qc.setQueryData(qk.generalSettings, s)
      void qc.invalidateQueries({ queryKey: backupsQuery.queryKey })
      // The destinations say whether the daily backup is on.
      void qc.invalidateQueries({ queryKey: qk.backupDestinations })
      setPassword("")
      setConfirm("")
      setEnabled(null)
      toast.success(s.autoBackup ? t("Sauvegardes automatiques activées.") : t("Sauvegardes automatiques désactivées."))
    },
    onError: (e) => {
      setErrors({ password: fieldError(e, "backupPassword") ?? "" })
      toastError(e)
    },
  })
  const saved = settings.data?.autoBackup ?? false
  const on = enabled ?? saved
  // The password fields are hidden when off: what they hold does not count.
  const newPassword = on ? password : ""
  const dirty = on !== saved || newPassword !== ""
  useUnsavedChanges(dirty)
  if (!settings.data) return null
  const s = settings.data
  const fixed = s.fixed?.backupPassword
  if (fixed) {
    return (
      <p className="text-sm text-muted-foreground">
        {tr(
          <>Mot de passe réglé par <code>{fixed}</code> : modifiable seulement à cet endroit.</>,
          <>Password set by <code>{fixed}</code>: it can only be changed there.</>,
        )}
      </p>
    )
  }
  const needPassword = on && !s.backupPasswordSet

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const errs: Record<string, string> = {}
    if ((needPassword || newPassword) && newPassword.length < MIN_PASSWORD) errs.password = t("Au moins {n} caractères.", { n: MIN_PASSWORD })
    else if (newPassword && newPassword !== confirm) errs.confirm = t("Les deux mots de passe sont différents.")
    setErrors(errs)
    if (Object.keys(errs).length) return
    save.mutate({ autoBackup: on, ...(newPassword ? { backupPassword: newPassword } : {}) })
  }

  return (
    <WriteGuard block>
      <form onSubmit={submit} noValidate className="space-y-4" data-testid="auto-backup-settings">
        <label className="flex items-center gap-3">
          <Switch checked={on} onCheckedChange={(v) => setEnabled(v)} />
          <span className="text-sm font-medium">{t("Une sauvegarde chaque jour")}</span>
        </label>
        {on && (
          <div className="grid gap-4 sm:grid-cols-2">
            <Field
              label={s.backupPasswordSet ? t("Nouveau mot de passe (facultatif)") : t("Mot de passe des sauvegardes")}
              htmlFor="auto-pw"
              help={t("Chiffre les secrets des sauvegardes. Gardez-le en lieu sûr : il est demandé pour restaurer.")}
              error={errors.password || undefined}
            >
              <Input id="auto-pw" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
            </Field>
            <Field label={t("Confirmer")} htmlFor="auto-pw2" error={errors.confirm || undefined}>
              <Input id="auto-pw2" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
            </Field>
          </div>
        )}
        <div className="flex justify-end">
          <Button type="submit" disabled={!dirty || save.isPending}>
            {save.isPending && <Loader2 className="animate-spin" />}
            {t("Enregistrer")}
          </Button>
        </div>
      </form>
    </WriteGuard>
  )
}

function DataVolumeCard() {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <HardDrive className="size-5 text-muted-foreground" /> {t("Copie complète du volume /data")}
        </CardTitle>
        <CardDescription>
          {t("Pour tout garder (base, certificats, journaux), copiez aussi le volume Docker, de préférence serveur arrêté :")}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-2">
        <div className="flex items-start gap-2">
          <pre className="min-w-0 flex-1 overflow-x-auto rounded-md bg-muted px-3 py-2 font-mono text-xs" data-testid="data-cmd">
            {DATA_BACKUP_CMD}
          </pre>
          <CopyButton value={DATA_BACKUP_CMD} iconOnly label={t("Copier la commande")} />
        </div>
        <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
          <TriangleAlert className="size-3.5 shrink-0" /> {t("Cette archive contient aussi la clé maîtresse qui déchiffre les secrets : rangez-la comme un mot de passe.")}
        </p>
      </CardContent>
    </Card>
  )
}
