import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { CircleAlert, CircleCheck, CloudUpload, FileDown, FlaskConical, KeyRound, Loader2, Pencil, Plus, Send, Trash2, TriangleAlert } from "lucide-react"
import { toast } from "sonner"
import { api, requestFile } from "@/api/client"
import { backupDestinationsQuery, qk } from "@/api/queries"
import type { BackupDestination, BackupDestinationInput } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { Field, FormError, LoadError } from "@/components/form-field"
import { WriteGuard } from "@/components/read-only"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { usePermissions } from "@/hooks/use-cluster"
import { followHost } from "@/lib/backup-destination"
import { fieldError, formError, toastError } from "@/lib/errors"
import { formatDate, formatDateTime } from "@/lib/format"
import { t } from "@/lib/i18n"
import { formatSize } from "@/lib/logs"
import { serverText } from "@/lib/server-text"

type Kind = BackupDestination["type"]

const kinds: { id: Kind; label: string; help: string }[] = [
  { id: "s3", label: t("Stockage S3"), help: t("Amazon S3, MinIO, Backblaze B2, OVHcloud, Scaleway… en HTTPS.") },
  { id: "sftp", label: t("Serveur SFTP"), help: t("Un serveur SSH ou un NAS. La clé du serveur est vérifiée à chaque envoi.") },
  { id: "folder", label: t("Dossier monté"), help: t("Un partage réseau (SMB, NFS) monté dans le conteneur par le fichier compose.") },
]
const kindLabel = Object.fromEntries(kinds.map((k) => [k.id, k.label])) as Record<Kind, string>

/** Where the files go, in one line. */
function place(d: BackupDestination): string {
  if (d.type === "s3") return [(d.endpoint || "https://s3.amazonaws.com").replace("https://", ""), d.bucket, d.prefix].filter(Boolean).join("/")
  if (d.type === "sftp") return `${d.user}@${d.host}${d.port && d.port !== 22 ? `:${d.port}` : ""} ${d.path === "." ? "" : d.path}`.trim()
  return d.path ?? ""
}

/** Copies of the daily backup outside the server: S3, SFTP or mounted folder. */
export function BackupDestinationsCard() {
  const qc = useQueryClient()
  const perms = usePermissions()
  const canEdit = perms.can("admin")
  const list = useQuery(backupDestinationsQuery)
  const [editing, setEditing] = React.useState<{ item: BackupDestination | null } | null>(null)
  const [deleting, setDeleting] = React.useState<BackupDestination | null>(null)
  const reload = () => void qc.invalidateQueries({ queryKey: qk.backupDestinations })

  const send = useMutation({
    mutationFn: (d: BackupDestination) => api.post("/backup/destinations/{id}/send", { params: { id: d.id } }),
    meta: { silent: true },
    onSuccess: (_r, d) => {
      toast.success(t("Envoi lancé vers « {name} ».", { name: d.name }), { description: t("Le résultat s'affiche dans le tableau.") })
      reload()
    },
    onError: (e) => toastError(e, t("Envoi impossible")),
  })
  const test = useMutation({
    mutationFn: (d: BackupDestination) => api.post("/backup/destinations/test", { body: { ...toInput(toForm(d)), id: d.id } }),
    meta: { silent: true },
    onSuccess: (r, d) => {
      if (r.ok) toast.success(t("« {name} » fonctionne depuis ce nœud.", { name: d.name }))
      else if (r.hostKey) toast.error(t("La clé du serveur a changé"), { description: t("Rien n'a été envoyé. Vérifiez le serveur, puis ouvrez la destination pour confirmer sa nouvelle clé.") })
      else toast.error(t("Échec du test de « {name} »", { name: d.name }), { description: serverText(r.error) })
    },
    onError: (e) => toastError(e),
  })
  const remove = useMutation({
    mutationFn: (id: string) => api.delete("/backup/destinations/{id}", { params: { id } }),
    onSuccess: () => {
      toast.success(t("Destination supprimée."))
      reload()
    },
  })

  const data = list.data
  return (
    <Card data-testid="backup-destinations">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <CloudUpload className="size-5 text-muted-foreground" /> {t("Copies hors du serveur")}
        </CardTitle>
        <CardDescription>
          {t("La sauvegarde automatique du jour, déjà chiffrée, est aussi envoyée ici. En cluster, seul le primaire envoie. Après un échec, Leazone réessaie plus tard et prévient par les notifications.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {list.isPending ? (
          <Skeleton className="h-16 w-full" />
        ) : list.isLoadingError ? (
          <LoadError error={list.error} onRetry={() => void list.refetch()} retrying={list.isFetching} />
        ) : (
          <>
            {data && !data.autoBackup && data.items.length > 0 && (
              <Alert>
                <TriangleAlert />
                <AlertDescription>{t("Les sauvegardes automatiques sont désactivées : rien n'est envoyé. Activez-les plus haut.")}</AlertDescription>
              </Alert>
            )}
            {data && !data.sends && data.items.length > 0 && (
              <p className="text-sm text-muted-foreground">{t("Ce nœud n'envoie pas : les résultats récents sont visibles sur le primaire. « Tester » vérifie l'accès depuis ce nœud.")}</p>
            )}
            {data?.items.length === 0 ? (
              <p className="rounded-lg border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
                {t("Aucune destination : si ce serveur est perdu, ses sauvegardes le sont aussi.")}
              </p>
            ) : (
              <div className="rounded-lg border">
                <Table stacked>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead>{t("Destination")}</TableHead>
                      <TableHead>{t("Dernier envoi")}</TableHead>
                      <TableHead className="w-0">
                        <span className="sr-only">{t("Actions")}</span>
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {data?.items.map((d) => (
                      <TableRow key={d.id} data-testid="backup-destination">
                        <TableCell label={t("Destination")} className="whitespace-normal">
                          <div className="min-w-0 space-y-0.5">
                            <p className="flex flex-wrap items-center gap-2 font-medium">
                              {d.name}
                              <Badge variant="secondary">{kindLabel[d.type]}</Badge>
                              {!d.enabled && <Badge variant="outline">{t("Désactivée")}</Badge>}
                            </p>
                            {place(d) !== d.name && <p className="font-mono text-xs break-all text-muted-foreground">{place(d)}</p>}
                          </div>
                        </TableCell>
                        <TableCell label={t("Dernier envoi")} className="whitespace-normal">
                          <LastResult d={d} />
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap items-center justify-end gap-1">
                            {canEdit && (
                              <Button variant="outline" size="sm" disabled={d.sending || send.isPending || !data.autoBackup} onClick={() => send.mutate(d)}>
                                {d.sending ? <Loader2 className="animate-spin" /> : <Send />} {t("Envoyer maintenant")}
                              </Button>
                            )}
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              disabled={d.sending || test.isPending}
                              title={t("Tester")}
                              aria-label={t("Tester {name}", { name: d.name })}
                              onClick={() => test.mutate(d)}
                            >
                              {test.isPending && test.variables?.id === d.id ? <Loader2 className="animate-spin" /> : <FlaskConical />}
                            </Button>
                            {canEdit && (
                              <>
                                <Button
                                  variant="ghost"
                                  size="icon-sm"
                                  title={t("Modifier")}
                                  aria-label={t("Modifier {name}", { name: d.name })}
                                  onClick={() => setEditing({ item: d })}
                                >
                                  <Pencil />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon-sm"
                                  className="text-muted-foreground hover:text-destructive"
                                  title={t("Supprimer")}
                                  aria-label={t("Supprimer {name}", { name: d.name })}
                                  onClick={() => setDeleting(d)}
                                >
                                  <Trash2 />
                                </Button>
                              </>
                            )}
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
            <WriteGuard>
              <Button variant="outline" onClick={() => setEditing({ item: null })} disabled={(data?.items.length ?? 0) >= 5}>
                <Plus /> {t("Ajouter une destination")}
              </Button>
            </WriteGuard>
          </>
        )}
      </CardContent>
      {editing && <DestinationDialog item={editing.item} onClose={() => setEditing(null)} />}
      {deleting && (
        <ConfirmDialog
          open
          onOpenChange={(o) => !o && setDeleting(null)}
          title={t("Supprimer la destination « {name} » ?", { name: deleting.name })}
          description={t("Plus rien n'y sera envoyé. Les copies déjà présentes y restent.")}
          confirmLabel={t("Supprimer")}
          destructive
          onConfirm={() => remove.mutateAsync(deleting.id)}
        />
      )}
    </Card>
  )
}

function LastResult({ d }: { d: BackupDestination }) {
  const s = d.state
  if (d.sending)
    return (
      <span className="inline-flex items-center gap-1.5 text-sm">
        <Loader2 className="size-4 animate-spin" /> {t("En cours…")}
      </span>
    )
  return (
    <div className="space-y-0.5 text-sm">
      {s.sentAt ? (
        <p className="flex items-center gap-1.5">
          {!s.error && <CircleCheck className="size-4 shrink-0 text-success" />}
          {formatDateTime(s.sentAt)}
          {s.size ? <span className="text-xs text-muted-foreground">({formatSize(s.size)})</span> : null}
        </p>
      ) : (
        !s.error && <p className="text-muted-foreground">{t("Rien envoyé pour l'instant")}</p>
      )}
      {s.error && (
        <p className="flex items-start gap-1.5 text-destructive">
          <CircleAlert className="mt-0.5 size-4 shrink-0" />
          <span className="min-w-0 break-words">{t("Échec le {date} : {error}", { date: formatDateTime(s.triedAt), error: serverText(s.error) })}</span>
        </p>
      )}
      {s.warning && <p className="text-xs text-warning">{serverText(s.warning)}</p>}
      {s.checkError ? (
        <p className="text-xs break-words text-destructive">{t("Copie inutilisable : {error}", { error: serverText(s.checkError) })}</p>
      ) : (
        s.checkedAt && <p className="text-xs text-muted-foreground">{t("Relue et vérifiée le {date}", { date: formatDateTime(s.checkedAt) })}</p>
      )}
    </div>
  )
}

// ---- form ----

type Form = {
  type: Kind
  name: string
  enabled: boolean
  keep: string
  endpoint: string
  region: string
  bucket: string
  prefix: string
  accessKey: string
  pathStyle: boolean
  ca: string
  host: string
  port: string
  user: string
  auth: "password" | "key"
  hostKey: string
  path: string
  secret: string
}

function toForm(d: BackupDestination | null): Form {
  return {
    type: d?.type ?? "s3",
    name: d?.name ?? "",
    enabled: d?.enabled ?? true,
    keep: String(d?.keep ?? 30),
    endpoint: d?.endpoint ?? "",
    region: d?.region ?? "",
    bucket: d?.bucket ?? "",
    prefix: d?.prefix ?? "",
    accessKey: d?.accessKey ?? "",
    pathStyle: d?.pathStyle ?? false,
    ca: d?.ca ?? "",
    host: d?.host ?? "",
    port: String(d?.port || 22),
    user: d?.user ?? "",
    auth: d?.auth || "password",
    hostKey: d?.hostKey ?? "",
    path: d?.path ?? "",
    secret: "",
  }
}

const toInput = (f: Form): BackupDestinationInput => ({ ...f, keep: Number(f.keep) || 0, port: Number(f.port) || 0 })

const allFields = ["type", "name", "keep", "endpoint", "region", "bucket", "prefix", "accessKey", "ca", "host", "port", "user", "auth", "hostKey", "path", "secret"]

/** Same server and account as saved: the server then keeps the secret. */
function samePlace(a: Form, b: Form): boolean {
  return (["type", "endpoint", "region", "bucket", "accessKey", "host", "port", "user", "auth", "hostKey"] as const).every((k) => a[k] === b[k])
}

function DestinationDialog({ item, onClose }: { item: BackupDestination | null; onClose: () => void }) {
  const qc = useQueryClient()
  const saved = toForm(item)
  const [form, setForm] = React.useState<Form>(saved)

  const test = useMutation({
    mutationFn: (f: Form) => api.post("/backup/destinations/test", { body: { ...toInput(f), ...(item ? { id: item.id } : {}) } }),
    meta: { silent: true },
  })
  const save = useMutation({
    mutationFn: (f: Form) =>
      item ? api.put("/backup/destinations/{id}", { params: { id: item.id }, body: toInput(f) }) : api.post("/backup/destinations", { body: toInput(f) }),
    meta: { silent: true },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.backupDestinations })
      toast.success(item ? t("Destination modifiée.") : t("Destination ajoutée."))
      onClose()
    },
  })
  const set = (patch: Partial<Form>) => {
    setForm((f) => followHost({ ...f, ...patch }, f, saved))
    test.reset()
    save.reset()
  }
  const failed = save.error ?? test.error
  const err = (k: string) => fieldError(failed, k)
  const keep = !!item?.secretSet && samePlace(form, saved)
  const secretHelp = keep ? t("Laissez vide pour garder celui enregistré.") : item ? t("Le serveur ou le compte a changé : à saisir à nouveau.") : undefined
  const result = test.data
  const kind = kinds.find((k) => k.id === form.type)

  const input = (k: keyof Form, props?: React.ComponentProps<typeof Input>) => (
    <Input
      id={`bd-${k}`}
      autoCapitalize="none"
      autoComplete="off"
      spellCheck={false}
      value={String(form[k])}
      onChange={(e) => set({ [k]: e.target.value } as Partial<Form>)}
      {...props}
    />
  )

  const requestOpenChange = useDiscardGuard({ open: true, onOpenChange: (o) => !o && onClose(), value: form })
  return (
    <Dialog open onOpenChange={requestOpenChange}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-xl">
        <form
          className="space-y-4"
          noValidate
          onSubmit={(e) => {
            e.preventDefault()
            test.reset()
            save.mutate(form)
          }}
        >
          <DialogHeader>
            <DialogTitle>{item ? t("Modifier la destination") : t("Ajouter une destination")}</DialogTitle>
            <DialogDescription>{t("Seul le fichier déjà chiffré est envoyé. Leazone n'y supprime que ses propres copies.")}</DialogDescription>
          </DialogHeader>
          <Field label={t("Type")} htmlFor="bd-type" help={kind?.help} error={err("type")}>
            <Select value={form.type} onValueChange={(v) => set({ type: v as Kind, path: "", secret: "" })}>
              <SelectTrigger id="bd-type" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {kinds.map((k) => (
                  <SelectItem key={k.id} value={k.id}>
                    {k.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>

          {form.type === "s3" && (
            <>
              <Field label={t("Adresse du serveur")} htmlFor="bd-endpoint" help={t("Vide : Amazon S3. Sinon, l'adresse HTTPS du service, sans le bucket.")} error={err("endpoint")}>
                {input("endpoint", { placeholder: "https://s3.fr-par.scw.cloud", inputMode: "url" })}
              </Field>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label={t("Région")} htmlFor="bd-region" help={t("Demandée par Amazon. Ailleurs : celle du service, sinon laissez vide.")} error={err("region")}>
                  {input("region", { placeholder: "eu-west-3" })}
                </Field>
                <Field label={t("Bucket")} htmlFor="bd-bucket" error={err("bucket")}>
                  {input("bucket")}
                </Field>
                <Field label={t("Préfixe (facultatif)")} htmlFor="bd-prefix" help={t("Sous-dossier dans le bucket.")} error={err("prefix")}>
                  {input("prefix", { placeholder: "leazone" })}
                </Field>
                <Field label={t("Clé d'accès")} htmlFor="bd-accessKey" error={err("accessKey")}>
                  {input("accessKey")}
                </Field>
              </div>
              <Field label={t("Clé secrète")} htmlFor="bd-secret" help={secretHelp} error={err("secret")}>
                {input("secret", { type: "password", autoComplete: "new-password" })}
              </Field>
              <label className="flex items-center justify-between gap-3 text-sm">
                <span>
                  <span className="font-medium">{t("Bucket dans le chemin")}</span>
                  <span className="block text-xs text-muted-foreground">{t("https://serveur/bucket au lieu de https://bucket.serveur. Utile pour MinIO.")}</span>
                </span>
                <Switch checked={form.pathStyle} onCheckedChange={(pathStyle) => set({ pathStyle })} aria-label={t("Bucket dans le chemin")} />
              </label>
              <Field
                label={t("Autorité de certification (facultatif)")}
                htmlFor="bd-ca"
                help={t("Certificat PEM, si le serveur utilise une autorité privée. La vérification TLS reste toujours active.")}
                error={err("ca")}
              >
                <Textarea id="bd-ca" rows={3} spellCheck={false} className="font-mono text-xs" placeholder="-----BEGIN CERTIFICATE-----" value={form.ca} onChange={(e) => set({ ca: e.target.value })} />
              </Field>
            </>
          )}

          {form.type === "sftp" && (
            <>
              <div className="grid gap-4 sm:grid-cols-[1fr_7rem]">
                <Field label={t("Serveur")} htmlFor="bd-host" error={err("host")}>
                  {input("host", { placeholder: t("nas.maison.lan") })}
                </Field>
                <Field label={t("Port")} htmlFor="bd-port" error={err("port")}>
                  {input("port", { inputMode: "numeric" })}
                </Field>
              </div>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label={t("Utilisateur")} htmlFor="bd-user" error={err("user")}>
                  {input("user")}
                </Field>
                <Field label={t("Connexion par")} htmlFor="bd-auth" error={err("auth")}>
                  <Select value={form.auth} onValueChange={(v) => set({ auth: v as Form["auth"], secret: "" })}>
                    <SelectTrigger id="bd-auth" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="password">{t("Mot de passe")}</SelectItem>
                      <SelectItem value="key">{t("Clé privée")}</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
              </div>
              {form.auth === "key" ? (
                <Field label={t("Clé privée")} htmlFor="bd-secret" help={secretHelp ?? t("Une clé réservée à Leazone, sans phrase secrète.")} error={err("secret")}>
                  <Textarea
                    id="bd-secret"
                    rows={4}
                    spellCheck={false}
                    autoComplete="off"
                    className="font-mono text-xs"
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                    value={form.secret}
                    onChange={(e) => set({ secret: e.target.value })}
                  />
                </Field>
              ) : (
                <Field label={t("Mot de passe")} htmlFor="bd-secret" help={secretHelp} error={err("secret")}>
                  {input("secret", { type: "password", autoComplete: "new-password" })}
                </Field>
              )}
              <Field label={t("Dossier sur le serveur")} htmlFor="bd-path" help={t("Il doit exister. Vide : le dossier de départ du compte.")} error={err("path")}>
                {input("path", { placeholder: "/sauvegardes/leazone", className: "font-mono" })}
              </Field>
              {form.hostKey && form.hostKey === item?.hostKey && item.fingerprint && (
                <p className="flex items-start gap-2 text-xs text-muted-foreground">
                  <KeyRound className="mt-0.5 size-3.5 shrink-0" />
                  <span className="min-w-0">
                    {t("Clé du serveur confirmée :")} <span className="font-mono break-all">{item.fingerprint}</span>
                  </span>
                </p>
              )}
              {err("hostKey") && <FormError message={err("hostKey")} />}
            </>
          )}

          {form.type === "folder" && (
            <Field
              label={t("Dossier dans le conteneur")}
              htmlFor="bd-path"
              help={t("Chemin complet où le partage est monté (voir le README). En cluster, le même montage est nécessaire sur les deux nœuds.")}
              error={err("path")}
            >
              {input("path", { placeholder: "/backup", className: "font-mono" })}
            </Field>
          )}

          <div className="grid gap-4 border-t pt-4 sm:grid-cols-2">
            <Field label={t("Nom (facultatif)")} htmlFor="bd-name" error={err("name")}>
              {input("name", { maxLength: 60, spellCheck: undefined, autoCapitalize: undefined })}
            </Field>
            <Field label={t("Copies gardées")} htmlFor="bd-keep" help={t("Une par jour et par nœud, 365 au plus.")} error={err("keep")}>
              {input("keep", { type: "number", inputMode: "numeric", min: 1, max: 365 })}
            </Field>
          </div>
          <label className="flex items-center justify-between gap-3 text-sm font-medium">
            {t("Envoyer chaque jour")}
            <Switch checked={form.enabled} onCheckedChange={(enabled) => set({ enabled })} aria-label={t("Envoyer chaque jour")} />
          </label>

          <div aria-live="polite" className="space-y-3">
            {result?.ok && (
              <Alert className="border-success/40">
                <CircleCheck className="text-success" />
                <AlertDescription>{t("Test réussi : écriture, liste, lecture et suppression.")}</AlertDescription>
              </Alert>
            )}
            {result && !result.ok && !result.hostKey && <FormError message={serverText(result.error)} />}
            {result?.hostKey && (
              <Alert className="has-[>svg]:grid-cols-[calc(var(--spacing)*4)_minmax(0,1fr)]" variant={result.changed ? "destructive" : undefined} data-testid="host-key">
                <KeyRound />
                <AlertDescription className="min-w-0 space-y-2">
                  <p className="min-w-0 break-words">
                    {result.changed
                      ? t("La clé de ce serveur n'est plus celle confirmée : serveur réinstallé, ou quelqu'un se fait passer pour lui. Rien n'a été envoyé.")
                      : t("Première connexion : vérifiez que cette empreinte est bien celle de votre serveur. Rien n'a été envoyé.")}
                  </p>
                  <p className="min-w-0 font-mono text-xs break-all">{result.fingerprint}</p>
                  <p className="text-xs">
                    {t("Sur le serveur :")} <code className="break-all">ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code>
                  </p>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      const next = { ...form, hostKey: result.hostKey }
                      set({ hostKey: result.hostKey })
                      // A saved secret does not follow a new key: typed again first.
                      if (next.secret) test.mutate(next)
                    }}
                  >
                    {t("C'est bien mon serveur")}
                  </Button>
                </AlertDescription>
              </Alert>
            )}
            <FormError message={formError(failed, allFields)} />
          </div>
          <DialogFooter className="gap-2">
            <Button type="button" variant="outline" className="sm:mr-auto" disabled={test.isPending || save.isPending} onClick={() => test.mutate(form)}>
              {test.isPending ? <Loader2 className="animate-spin" /> : <FlaskConical />} {t("Tester")}
            </Button>
            <Button type="button" variant="outline" onClick={() => requestOpenChange(false)}>
              {t("Annuler")}
            </Button>
            <Button type="submit" disabled={save.isPending || test.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {t("Enregistrer")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

// ---- restore ----

/** Picks a backup on a destination and gives its content to the restore form. */
export function RemoteBackupPicker({ onPick }: { onPick: (f: { name: string; size: number; content: string }) => void }) {
  const list = useQuery(backupDestinationsQuery)
  const [open, setOpen] = React.useState(false)
  const items = list.data?.items ?? []
  if (items.length === 0) return null
  return (
    <>
      <Button type="button" variant="outline" onClick={() => setOpen(true)}>
        <FileDown /> {t("Depuis une destination…")}
      </Button>
      {open && (
        <PickerDialog
          items={items}
          onClose={() => setOpen(false)}
          onPick={(f) => {
            onPick(f)
            setOpen(false)
          }}
        />
      )}
    </>
  )
}

function PickerDialog({
  items,
  onClose,
  onPick,
}: {
  items: BackupDestination[]
  onClose: () => void
  onPick: (f: { name: string; size: number; content: string }) => void
}) {
  const [id, setId] = React.useState(items[0].id)
  const files = useQuery({
    queryKey: [...qk.backupDestinations, id, "files"],
    queryFn: () => api.get("/backup/destinations/{id}/files", { params: { id } }),
    retry: false,
    staleTime: 0,
    gcTime: 0,
  })
  // onPick is given to mutate(): not called when the dialog was closed meanwhile.
  const load = useMutation({
    mutationFn: async (name: string) => {
      const { blob } = await requestFile("get", "/backup/destinations/{id}/files/{name}", { params: { id, name } })
      return { name, size: blob.size, content: await blob.text() }
    },
    meta: { silent: true },
    onError: (e) => toastError(e, t("Lecture impossible")),
  })
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{t("Choisir une sauvegarde")}</DialogTitle>
          <DialogDescription>{t("Le fichier est seulement chargé dans le formulaire : rien n'est restauré avant votre confirmation.")}</DialogDescription>
        </DialogHeader>
        <Field label={t("Destination")} htmlFor="bp-dest">
          <Select value={id} onValueChange={setId}>
            <SelectTrigger id="bp-dest" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {items.map((d) => (
                <SelectItem key={d.id} value={d.id}>
                  {d.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
        {files.isPending ? (
          <Skeleton className="h-24 w-full" />
        ) : files.isLoadingError ? (
          <LoadError error={files.error} onRetry={() => void files.refetch()} retrying={files.isFetching} />
        ) : files.data.items.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("Aucune sauvegarde de Leazone à cet endroit.")}</p>
        ) : (
          <ul className="max-h-80 divide-y overflow-y-auto rounded-lg border">
            {files.data.items.map((f) => (
              <li key={f.name} className="flex items-center gap-3 px-3 py-2">
                <div className="min-w-0 flex-1 text-sm">
                  <p className="flex flex-wrap items-center gap-x-2">
                    <span className="font-medium tabular-nums">{formatDate(`${f.date}T00:00:00`)}</span>
                    <span className="text-muted-foreground">
                      {f.node || "leazone"} · {formatSize(f.size)}
                    </span>
                    {!f.mine && <Badge variant="outline">{t("autre nœud ou installation")}</Badge>}
                  </p>
                  <p className="truncate font-mono text-xs text-muted-foreground" title={f.name}>
                    {f.name}
                  </p>
                </div>
                <Button type="button" size="sm" variant="outline" disabled={load.isPending} aria-label={t("Choisir {name}", { name: f.name })} onClick={() => load.mutate(f.name, { onSuccess: onPick })}>
                  {load.isPending && load.variables === f.name && <Loader2 className="animate-spin" />}
                  {t("Choisir")}
                </Button>
              </li>
            ))}
          </ul>
        )}
      </DialogContent>
    </Dialog>
  )
}
