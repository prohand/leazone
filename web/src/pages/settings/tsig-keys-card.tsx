import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { KeyRound, Loader2, Plus } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk, tsigKeysQuery } from "@/api/queries"
import type { RecordType, TsigAlgorithm, TsigKey, TsigUsage } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { EmptyState } from "@/components/empty-state"
import { Field, FormError, LoadError } from "@/components/form-field"
import { SecretOnceDialog } from "@/components/secret-once-dialog"
import { BlockSpinner } from "@/components/spinner"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { useZoneNames, ZonePicker } from "@/components/zone-picker"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { recordTypes } from "@/lib/dns"
import { fieldError, formError } from "@/lib/errors"
import { t, tr } from "@/lib/i18n"
import { lines } from "@/lib/net"

/**
 * TSIG keys of the dynamic DNS updates (RFC 2136): cert-manager,
 * external-dns, acme.sh or nsupdate change records with them. Keys of the
 * other usage sign the copies of zones between DNS servers, and change
 * nothing. The secret is made by the server and shown once.
 */
export function TsigKeysCard() {
  const qc = useQueryClient()
  const list = useQuery(tsigKeysQuery)
  const zoneNames = useZoneNames()
  const [editing, setEditing] = React.useState<{ key: TsigKey | null } | null>(null)
  const [created, setCreated] = React.useState<{ key: TsigKey; secret: string } | null>(null)
  const [deleting, setDeleting] = React.useState<TsigKey | null>(null)

  const remove = useMutation({
    mutationFn: (id: string) => api.delete("/dns/tsig-keys/{id}", { params: { id } }),
    onSuccess: () => {
      toast.success(t("Clé supprimée."))
      void qc.invalidateQueries({ queryKey: qk.tsigKeys })
    },
  })

  const items = list.data?.items ?? []
  return (
    <Card data-testid="tsig-card">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1.5">
          <CardTitle icon={KeyRound}>{t("Clés TSIG")}</CardTitle>
          <CardDescription>
            {t(
              "Pour modifier des enregistrements depuis un autre outil (cert-manager, external-dns, acme.sh, nsupdate) par mise à jour DNS dynamique. Une mise à jour sans clé valide est toujours refusée. Seuls les enregistrements ajoutés à la main peuvent changer, jamais ceux du DHCP.",
            )}{" "}
            {t("Une clé de transfert sert seulement à signer la copie de zones entre serveurs DNS : elle ne peut rien modifier.")}
          </CardDescription>
        </div>
        <Button onClick={() => setEditing({ key: null })}>
          <Plus /> {t("Créer une clé")}
        </Button>
      </CardHeader>
      <CardContent>
        {list.isPending ? (
          <BlockSpinner />
        ) : list.isLoadingError ? (
          <LoadError error={list.error} onRetry={() => void list.refetch()} retrying={list.isFetching} />
        ) : items.length === 0 ? (
          <EmptyState icon={KeyRound} title={t("Aucune clé")} description={t("Créez une clé pour autoriser les mises à jour dynamiques ou les transferts de zone.")} />
        ) : (
          <div className="rounded-lg border">
            <Table stacked>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{t("Nom")}</TableHead>
                  <TableHead>{t("Algorithme")}</TableHead>
                  <TableHead>Zones</TableHead>
                  <TableHead>{t("Limites")}</TableHead>
                  <TableHead>
                    <span className="sr-only">Actions</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((k) => (
                  <TableRow key={k.id}>
                    <TableCell label={t("Nom")} className="font-mono text-sm">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <span className="break-all">{k.name}</span>
                        {k.usage === "transfer" && (
                          <Badge variant="outline" className="font-sans">
                            {t("transferts")}
                          </Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell label={t("Algorithme")}>
                      <Badge variant="secondary">{k.algorithm}</Badge>
                    </TableCell>
                    <TableCell label="Zones" className="font-mono text-xs whitespace-normal">{k.usage === "transfer" ? "—" : zoneNames(k.zones).join(", ")}</TableCell>
                    <TableCell label={t("Limites")} className="text-xs whitespace-normal text-muted-foreground">
                      {k.usage === "transfer" ? (
                        t("Copie des zones où elle est choisie")
                      ) : (
                        <div>
                          <div>{tr("Noms :", "Names:")} {k.names?.length ? <span className="font-mono">{k.names.join(", ")}</span> : t("tous")}</div>
                          <div>{tr("Types :", "Types:")} {k.types?.length ? k.types.join(", ") : t("tous")}</div>
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="space-x-2 text-right whitespace-nowrap">
                      {k.usage !== "transfer" && (
                        <Button variant="outline" size="sm" onClick={() => setEditing({ key: k })}>
                          {t("Modifier")}
                        </Button>
                      )}
                      <Button variant="outline" size="sm" onClick={() => setDeleting(k)}>
                        {t("Supprimer")}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
      <KeyDialog
        tsigKey={editing?.key ?? null}
        open={!!editing}
        onOpenChange={(o) => !o && setEditing(null)}
        onCreated={(key, secret) => {
          setEditing(null)
          // An imported secret is already known: nothing to show.
          if (secret) setCreated({ key, secret })
          else toast.success(t("Clé créée."))
        }}
      />
      <SecretOnceDialog
        title={t("Clé créée")}
        description={
          created
            ? created.key.usage === "transfer"
              ? t("Clé « {name} », algorithme {alg}. Mettez le même nom, le même algorithme et ce secret sur l'autre serveur DNS.", {
                  name: created.key.name ?? "",
                  alg: created.key.algorithm ?? "",
                })
              : t("Clé « {name} », algorithme {alg}. Donnez ce secret à l'outil qui fait les mises à jour.", {
                  name: created.key.name ?? "",
                  alg: created.key.algorithm ?? "",
                })
            : undefined
        }
        secret={created?.secret ?? null}
        onClose={() => setCreated(null)}
      />
      <ConfirmDialog
        open={!!deleting}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={t("Supprimer cette clé ?")}
        description={
          deleting?.usage === "transfer"
            ? t("Les copies de zones signées avec « {name} » seront refusées.", { name: deleting.name ?? "" })
            : t("Les outils qui utilisent « {name} » ne pourront plus modifier les enregistrements.", { name: deleting?.name ?? "" })
        }
        confirmLabel={t("Supprimer")}
        destructive
        onConfirm={() => deleting?.id && remove.mutateAsync(deleting.id)}
      />
    </Card>
  )
}

function KeyDialog({
  tsigKey,
  open,
  onOpenChange,
  onCreated,
}: {
  /** null = new key */
  tsigKey: TsigKey | null
  open: boolean
  onOpenChange: (o: boolean) => void
  onCreated: (key: TsigKey, secret: string) => void
}) {
  const qc = useQueryClient()
  const [name, setName] = React.useState("")
  const [algorithm, setAlgorithm] = React.useState<TsigAlgorithm>("hmac-sha256")
  const [zones, setZones] = React.useState<string[]>([])
  const [names, setNames] = React.useState("")
  const [types, setTypes] = React.useState<RecordType[]>([])
  const [usage, setUsage] = React.useState<TsigUsage>("update")
  const [secret, setSecret] = React.useState("")
  const transfer = usage === "transfer"

  const save = useMutation({
    mutationFn: async () => {
      const body = transfer
        ? { name: name.trim(), algorithm, usage, secret: secret.trim() || undefined }
        : { name: name.trim(), algorithm, usage, zones, names: lines(names), types }
      if (tsigKey?.id) {
        await api.put("/dns/tsig-keys/{id}", { params: { id: tsigKey.id }, body })
        return null
      }
      return api.post("/dns/tsig-keys", { body })
    },
    meta: { silent: true },
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: qk.tsigKeys })
      if (r?.item) onCreated(r.item, r.secret ?? "")
      else {
        toast.success(t("Clé modifiée."))
        onOpenChange(false)
      }
    },
  })

  const resetSave = save.reset
  React.useEffect(() => {
    if (open) {
      setName(tsigKey?.name ?? "")
      setAlgorithm(tsigKey?.algorithm ?? "hmac-sha256")
      setZones(tsigKey?.zones ?? [])
      setNames((tsigKey?.names ?? []).join("\n"))
      setTypes(tsigKey?.types ?? [])
      setUsage(tsigKey?.usage ?? "update")
      setSecret("")
      resetSave()
    }
  }, [open, tsigKey, resetSave])

  const toggleType = (type: RecordType, on: boolean) => setTypes((cur) => (on ? [...cur, type] : cur.filter((x) => x !== type)))
  const known = ["name", "algorithm", "usage", "secret", "zones", "names", "types"]

  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: [name, algorithm, zones, names, types, usage, secret] })
  return (
    <Dialog open={open} onOpenChange={requestOpenChange}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-lg">
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            save.mutate()
          }}
        >
          <DialogHeader>
            <DialogTitle>{tsigKey ? t("Modifier la clé {name}", { name: tsigKey.name ?? "" }) : t("Créer une clé TSIG")}</DialogTitle>
            <DialogDescription>
              {tsigKey
                ? t("Le nom, l'algorithme et le secret ne changent pas : pour un nouveau secret, créez une autre clé.")
                : t("Le secret est créé par le serveur et ne sera affiché qu'une seule fois.")}
            </DialogDescription>
          </DialogHeader>
          {!tsigKey && (
            <Field
              label={t("Usage de la clé")}
              htmlFor="tsig-usage"
              help={
                transfer
                  ? t("Signe la copie de zones avec un autre serveur DNS. La clé ne peut rien modifier.")
                  : t("Un autre outil modifie des enregistrements avec cette clé.")
              }
              error={fieldError(save.error, "usage")}
            >
              <Select value={usage} onValueChange={(v) => setUsage(v as TsigUsage)}>
                <SelectTrigger id="tsig-usage" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="update">{t("Mises à jour dynamiques")}</SelectItem>
                  <SelectItem value="transfer">{t("Transferts de zone")}</SelectItem>
                </SelectContent>
              </Select>
            </Field>
          )}
          {!tsigKey && (
            <div className="grid gap-4 sm:grid-cols-[1fr_10rem]">
              <Field label={t("Nom de la clé")} htmlFor="tsig-name" error={fieldError(save.error, "name")}>
                <Input
                  id="tsig-name"
                  autoFocus
                  autoCapitalize="none"
                  spellCheck={false}
                  className="font-mono"
                  value={name}
                  placeholder={transfer ? t("transfert") : "cert-manager"}
                  onChange={(e) => setName(e.target.value)}
                />
              </Field>
              <Field label={t("Algorithme")} htmlFor="tsig-alg" error={fieldError(save.error, "algorithm")}>
                <Select value={algorithm} onValueChange={(v) => setAlgorithm(v as TsigAlgorithm)}>
                  <SelectTrigger id="tsig-alg" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="hmac-sha256">hmac-sha256</SelectItem>
                    <SelectItem value="hmac-sha512">hmac-sha512</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
            </div>
          )}
          {transfer ? (
            <Field
              label={t("Secret de l'autre serveur (facultatif)")}
              htmlFor="tsig-secret"
              help={t("Si la clé existe déjà sur l'autre serveur, collez son secret (base64). Vide = nouveau secret.")}
              error={fieldError(save.error, "secret")}
            >
              <Input
                id="tsig-secret"
                type="password"
                autoComplete="off"
                className="font-mono"
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
              />
            </Field>
          ) : (
            <>
              <Field label={t("Zones autorisées")} htmlFor="tsig-zones" error={fieldError(save.error, "zones")}>
                <ZonePicker id="tsig-zones" value={zones} onChange={setZones} invalid={!!fieldError(save.error, "zones")} />
              </Field>
              <Field
                label={t("Noms autorisés (facultatif)")}
                htmlFor="tsig-names"
                help={t("Un par ligne, relatif à la zone (@ = la zone elle-même, * = n'importe quelle suite). Vide = tous les noms. Ex. : _acme-challenge et _acme-challenge.*")}
                error={fieldError(save.error, "names")}
              >
                <Textarea
                  id="tsig-names"
                  rows={3}
                  className="font-mono text-sm"
                  spellCheck={false}
                  value={names}
                  placeholder={"_acme-challenge\n_acme-challenge.*"}
                  onChange={(e) => setNames(e.target.value)}
                />
              </Field>
              <div className="space-y-2">
                <Label>{t("Types autorisés (facultatif)")}</Label>
                <div className="flex flex-wrap gap-x-4 gap-y-2">
                  {recordTypes.map((type) => (
                    <div key={type} className="flex items-center gap-1.5">
                      <Checkbox id={`tsig-type-${type}`} checked={types.includes(type)} onCheckedChange={(v) => toggleType(type, v === true)} />
                      <Label htmlFor={`tsig-type-${type}`} className="font-mono text-sm font-normal">
                        {type}
                      </Label>
                    </div>
                  ))}
                </div>
                <p className="text-xs text-muted-foreground">{t("Aucun coché = tous les types, sauf NS et DNAME si la clé est limitée à des noms. Pour les certificats : TXT.")}</p>
                {fieldError(save.error, "types") && <p className="text-sm text-destructive">{fieldError(save.error, "types")}</p>}
              </div>
            </>
          )}
          <FormError message={formError(save.error, known)} />
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => requestOpenChange(false)}>
              {t("Annuler")}
            </Button>
            <Button type="submit" disabled={save.isPending || (!transfer && zones.length === 0) || (!tsigKey && !name.trim())}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {tsigKey ? t("Enregistrer") : t("Créer")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
