import * as React from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { FileUp, Loader2 } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { ReservationImportResult, Scope } from "@/api/types"
import { Field, FormError } from "@/components/form-field"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { countLabel } from "@/lib/dhcp"
import { errorMessage, fieldError } from "@/lib/errors"
import { t, tr } from "@/lib/i18n"
import { cn } from "@/lib/utils"
import { serverText } from "@/lib/server-text"

/** Request body limit of the server is 1 MiB (JSON included). */
const MAX_FILE = 900 * 1024
/** Lines shown in the preview (the counts cover the whole file). */
const MAX_SHOWN = 300

/** Reads a CSV file: UTF-8, or Windows-1252 as saved by older spreadsheets. */
async function readText(f: File): Promise<string> {
  const buf = await f.arrayBuffer()
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(buf)
  } catch {
    return new TextDecoder("windows-1252").decode(buf)
  }
}

const actionLabel: Record<string, { label: string; className: string }> = {
  create: { label: t("à créer"), className: "border-success/40 text-success" },
  update: { label: t("à modifier"), className: "border-brand/40 text-brand" },
  unchanged: { label: t("inchangée"), className: "border-transparent bg-muted text-foreground" },
  error: { label: t("erreur"), className: "border-destructive/40 text-destructive" },
}

export function ReservationImportDialog({
  open,
  onOpenChange,
  scopes,
  defaultScopeId,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  scopes: Scope[]
  defaultScopeId?: string
}) {
  const qc = useQueryClient()
  const [text, setText] = React.useState("")
  const [fileName, setFileName] = React.useState("")
  const [scopeId, setScopeId] = React.useState("")
  const [preview, setPreview] = React.useState<ReservationImportResult | null>(null)
  const [fileError, setFileError] = React.useState("")
  const fileRef = React.useRef<HTMLInputElement>(null)

  // What is on screen now: the answer to an older text must not show as its preview.
  const current = React.useRef({ text, scopeId })
  React.useLayoutEffect(() => {
    current.current = { text, scopeId }
  })

  const run = useMutation({
    mutationFn: (v: { dryRun: boolean; text: string; scopeId: string }) =>
      api.post("/dhcp/reservations/import", { body: { csv: v.text, scopeId: v.scopeId || undefined, dryRun: v.dryRun } }),
    meta: { silent: true },
    onSuccess: (r, v) => {
      if (v.dryRun || !r.applied) {
        if (v.text === current.current.text && v.scopeId === current.current.scopeId) setPreview(r)
        return
      }
      void qc.invalidateQueries({ queryKey: qk.dhcp })
      void qc.invalidateQueries({ queryKey: qk.vlans })
      const parts = [
        r.created ? countLabel(r.created, t("réservation créée"), t("réservations créées")) : "",
        r.updated ? countLabel(r.updated, t("modifiée"), t("modifiées")) : "",
        r.unchanged ? countLabel(r.unchanged, t("inchangée"), t("inchangées")) : "",
      ].filter(Boolean)
      toast.success(t("Import terminé."), { description: parts.join(", ") })
      onOpenChange(false)
    },
  })

  React.useEffect(() => {
    if (!open) return
    setText("")
    setFileName("")
    setScopeId(defaultScopeId ?? (scopes.length === 1 ? (scopes[0].id ?? "") : ""))
    setPreview(null)
    setFileError("")
    run.reset()
    // Reset only when the dialog opens.
  }, [open])

  const changeText = (v: string) => {
    setText(v)
    setPreview(null)
    run.reset()
  }

  const pickFile = async (f: File | undefined) => {
    setFileError("")
    if (!f) return
    if (f.size > MAX_FILE) {
      setFileError(t("Fichier trop gros (900 Ko au plus) : découpez-le en plusieurs imports."))
      return
    }
    setFileName(f.name)
    changeText(await readText(f))
  }

  const lines = preview?.lines ?? []
  // Errors first: they are what the user has to fix.
  const shown = [...lines].sort((a, b) => Number(b.action === "error") - Number(a.action === "error") || (a.line ?? 0) - (b.line ?? 0))
  const changes = (preview?.created ?? 0) + (preview?.updated ?? 0)
  const csvError = fieldError(run.error, "csv")

  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: [text, scopeId] })
  return (
    <Dialog open={open} onOpenChange={requestOpenChange}>
      <DialogContent className="max-h-[92svh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>{t("Importer des réservations")}</DialogTitle>
          <DialogDescription>
            {t(
              "Fichier CSV avec une ligne d'en-tête. Colonnes : scope (nom de l'étendue) ou network, mac, ip, hostname, description, clientId (facultatif). Séparateur « ; » ou « , ». Une colonne absente du fichier ne change rien aux réservations existantes. Astuce : exportez d'abord pour obtenir un modèle.",
            )}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={fileRef}
              type="file"
              accept=".csv,.txt,text/csv,text/plain"
              className="hidden"
              onChange={(e) => {
                void pickFile(e.target.files?.[0])
                e.target.value = ""
              }}
            />
            <Button type="button" variant="outline" onClick={() => fileRef.current?.click()}>
              <FileUp /> {t("Choisir un fichier")}
            </Button>
            {fileName && <span className="truncate text-sm text-muted-foreground">{fileName}</span>}
          </div>
          {fileError && <FormError message={fileError} />}
          <Field label={t("Contenu")} htmlFor="ri-text" error={csvError} help={t("Vous pouvez aussi coller le contenu ici.")}>
            <Textarea
              id="ri-text"
              rows={6}
              className="font-mono text-xs"
              spellCheck={false}
              value={text}
              onChange={(e) => changeText(e.target.value)}
              placeholder={`scope;mac;ip;hostname;description\nLAN;aa:bb:cc:dd:ee:ff;192.168.20.20;${tr("imprimante;RDC", "printer;Ground floor")}`}
            />
          </Field>
          <Field
            label={t("Étendue par défaut")}
            htmlFor="ri-scope"
            help={t("Pour les lignes sans colonne scope ni network.")}
          >
            <Select
              value={scopeId || "none"}
              onValueChange={(v) => {
                setScopeId(v === "none" ? "" : v)
                setPreview(null)
              }}
            >
              <SelectTrigger id="ri-scope" className="w-full sm:w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="none">{t("Aucune (colonne obligatoire)")}</SelectItem>
                {scopes.map((s) => (
                  <SelectItem key={s.id} value={s.id ?? ""}>
                    {s.name} <span className="font-mono text-xs text-muted-foreground">{s.network}</span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>

          {preview && (
            <div className="space-y-2">
              <div className="flex flex-wrap gap-2 text-sm">
                <Badge variant="outline" className={actionLabel.create.className}>
                  {countLabel(preview.created ?? 0, t("à créer"), t("à créer"))}
                </Badge>
                <Badge variant="outline" className={actionLabel.update.className}>
                  {countLabel(preview.updated ?? 0, t("à modifier"), t("à modifier"))}
                </Badge>
                <Badge variant="outline" className={actionLabel.unchanged.className}>
                  {countLabel(preview.unchanged ?? 0, t("inchangée"), t("inchangées"))}
                </Badge>
                <Badge variant="outline" className={actionLabel.error.className}>
                  {countLabel(preview.errors ?? 0, t("erreur"), t("erreurs"))}
                </Badge>
              </div>
              {(preview.errors ?? 0) > 0 && (
                <p className="text-sm text-destructive">
                  {t("Rien n'est enregistré tant qu'une ligne est en erreur : corrigez le fichier puis vérifiez à nouveau.")}
                </p>
              )}
              <div className="max-h-72 overflow-auto rounded-lg border">
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="w-14">{t("Ligne")}</TableHead>
                      <TableHead>IP</TableHead>
                      <TableHead className="hidden sm:table-cell">{t("MAC / identifiant")}</TableHead>
                      <TableHead className="hidden md:table-cell">{t("Étendue")}</TableHead>
                      <TableHead>{t("Résultat")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {shown.slice(0, MAX_SHOWN).map((l) => {
                      const a = actionLabel[l.action ?? "error"] ?? actionLabel.error
                      return (
                        <TableRow key={l.line} className={cn(l.action === "error" && "bg-destructive/5")}>
                          <TableCell className="tabular-nums">{l.line}</TableCell>
                          <TableCell className="font-mono text-xs">
                            {l.ip || "—"}
                            {l.hostname && <span className="block font-sans text-muted-foreground">{l.hostname}</span>}
                          </TableCell>
                          <TableCell className="hidden font-mono text-xs sm:table-cell">{l.mac || l.clientId || "—"}</TableCell>
                          <TableCell className="hidden text-sm md:table-cell">{l.scopeName || "—"}</TableCell>
                          <TableCell className="text-sm whitespace-normal">
                            <Badge variant="outline" className={a.className}>
                              {a.label}
                            </Badge>
                            {l.error && <span className="mt-1 block text-destructive">{serverText(l.error)}</span>}
                          </TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </div>
              {shown.length > MAX_SHOWN && (
                <p className="text-xs text-muted-foreground">{t("{n} premières lignes affichées sur {total}.", { n: MAX_SHOWN, total: lines.length })}</p>
              )}
            </div>
          )}
          {run.isError && !csvError && <FormError message={errorMessage(run.error)} />}
        </div>

        <DialogFooter>
          <Button type="button" variant="ghost" onClick={() => requestOpenChange(false)}>
            {t("Annuler")}
          </Button>
          {preview && (preview.errors ?? 0) === 0 && changes > 0 ? (
            <Button type="button" disabled={run.isPending} onClick={() => run.mutate({ dryRun: false, text, scopeId })}>
              {run.isPending && <Loader2 className="animate-spin" />}
              {changes > 1 ? t("Importer {n} réservations", { n: changes }) : t("Importer 1 réservation")}
            </Button>
          ) : (
            <Button type="button" disabled={run.isPending || !text.trim() || (!!preview && (preview.errors ?? 0) === 0)} onClick={() => run.mutate({ dryRun: true, text, scopeId })}>
              {run.isPending && <Loader2 className="animate-spin" />}
              {preview && (preview.errors ?? 0) === 0 ? t("Rien à importer") : tr("Vérifier", "Check")}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
