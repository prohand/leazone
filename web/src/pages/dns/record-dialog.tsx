import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Loader2 } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { dnsViewsQuery, qk } from "@/api/queries"
import type { DnsRecord, RecordData, RecordInput, RecordType, Zone } from "@/api/types"
import { Field, FormError } from "@/components/form-field"
import { Button } from "@/components/ui/button"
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
import { Textarea } from "@/components/ui/textarea"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { caaTags, humanDuration, numberedChoices, recordTypeHelp, recordTypes, svcParamKeys } from "@/lib/dns"
import { fieldError, formError } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { isIPv4, isIPv6 } from "@/lib/net"
import { quoteTxt, txtLines, txtStrings, txtText } from "@/lib/txt"

type DataKey = keyof RecordData
// split: the strings of a TXT are given one per line, in "strings".
type Form = { name: string; type: RecordType; ttl: string; viewId: string; split: boolean } & Record<DataKey, string>

// Data fields of each type, in display order.
const fieldsByType: Record<RecordType, DataKey[]> = {
  A: ["ip"],
  AAAA: ["ip"],
  CNAME: ["target"],
  PTR: ["target"],
  NS: ["host"],
  MX: ["preference", "exchange"],
  TXT: ["text"],
  SRV: ["priority", "weight", "port", "target"],
  CAA: ["flags", "tag", "value"],
  HTTPS: ["priority", "target", "params"],
  SVCB: ["priority", "target", "params"],
  TLSA: ["usage", "selector", "matchingType", "certificate"],
  SSHFP: ["algorithm", "fingerprintType", "fingerprint"],
  NAPTR: ["order", "preference", "naptrFlags", "service", "regexp", "replacement"],
  URI: ["priority", "weight", "uri"],
  DNAME: ["target"],
}
// Types that can be limited to a view (dnsconf.ViewTypes).
const viewTypes: RecordType[] = ["A", "AAAA", "CNAME"]
const everyone = "all"
const numeric: DataKey[] = ["preference", "priority", "weight", "port", "flags", "usage", "selector", "matchingType", "algorithm", "fingerprintType", "order"]
// Fields that may stay empty.
const optional: DataKey[] = ["params", "naptrFlags", "service", "regexp", "replacement"]
const allDataKeys: DataKey[] = [
  "ip", "target", "host", "preference", "exchange", "text", "strings", "priority", "weight", "port", "flags", "tag", "value", "params",
  "usage", "selector", "matchingType", "certificate", "algorithm", "fingerprintType", "fingerprint", "order", "naptrFlags", "service", "regexp",
  "replacement", "uri",
]
const long: DataKey[] = ["params", "value", "certificate", "fingerprint", "regexp", "replacement", "uri"]
// Fields side by side, by type.
const columns: Partial<Record<RecordType, string>> = {
  SRV: "sm:grid-cols-3",
  TLSA: "sm:grid-cols-3",
  SSHFP: "sm:grid-cols-2",
  NAPTR: "sm:grid-cols-4",
  URI: "sm:grid-cols-2",
  MX: "sm:grid-cols-[8rem_1fr]",
  HTTPS: "sm:grid-cols-[8rem_1fr]",
  SVCB: "sm:grid-cols-[8rem_1fr]",
  CAA: "sm:grid-cols-[10rem_1fr]",
}

function dataLabel(type: RecordType, k: DataKey): { label: string; placeholder?: string; help?: string } {
  switch (k) {
    case "ip":
      return type === "A"
        ? { label: t("Adresse IPv4"), placeholder: "192.168.1.10" }
        : { label: t("Adresse IPv6"), placeholder: "fd00::10" }
    case "target":
      if (type === "HTTPS" || type === "SVCB")
        return {
          label: t("Nom cible"),
          placeholder: ".",
          help: t("« . » = ce nom lui-même. En mode alias : le nom vers lequel renvoyer."),
        }
      if (type === "CNAME") return { label: t("Nom cible"), placeholder: "nas", help: t("Nom relatif à la zone, ou complet avec un point final (ex. : exemple.com.).") }
      if (type === "DNAME") return { label: t("Domaine cible"), placeholder: t("nouveau.lan."), help: t("Nom relatif à la zone, ou complet avec un point final (ex. : exemple.com.).") }
      if (type === "PTR") return { label: t("Nom de la machine"), placeholder: t("nas.maison.lan."), help: t("Nom complet avec un point final.") }
      return { label: t("Serveur cible"), placeholder: t("sip.maison.lan."), help: t("Machine qui offre le service.") }
    case "host":
      return { label: t("Serveur DNS"), placeholder: t("ns1.maison.lan.") }
    case "preference":
      if (type === "NAPTR") return { label: t("Préférence"), placeholder: "10" }
      return { label: t("Priorité"), placeholder: "10", help: t("Le plus petit nombre est essayé en premier.") }
    case "exchange":
      return { label: t("Serveur de messagerie"), placeholder: "mail", help: t("« . » avec la priorité 0 : ce nom ne reçoit pas de courrier.") }
    case "text":
      return { label: t("Texte"), placeholder: "v=spf1 mx -all", help: t("Les textes longs sont découpés automatiquement. Il peut être vide.") }
    case "strings":
      return {
        label: t("Chaînes"),
        placeholder: "txtvers=1\nrp=ipp/print",
        help: t("Une par ligne, dans l'ordre. Entre guillemets si elle est vide, ou commence ou finit par une espace : \"\"."),
      }
    case "priority":
      if (type === "HTTPS" || type === "SVCB")
        return { label: t("Priorité"), placeholder: "1", help: t("0 = alias vers un autre nom. Sinon, le plus petit est essayé en premier.") }
      return { label: t("Priorité"), placeholder: "10" }
    case "weight":
      return { label: t("Poids"), placeholder: "5" }
    case "port":
      return { label: t("Port"), placeholder: "5060" }
    case "flags":
      return { label: t("Drapeau") }
    case "tag":
      return { label: t("Étiquette") }
    case "value":
      return {
        label: t("Valeur"),
        placeholder: "letsencrypt.org",
        help: t("issue / issuewild : nom de l'autorité (ex. : letsencrypt.org), ou « ; » pour n'en autoriser aucune. iodef : mailto:… ou https://…"),
      }
    case "params":
      return {
        label: t("Paramètres (facultatif)"),
        placeholder: "alpn=h2,h3 port=443",
        help: t("Forme clé=valeur, séparés par des espaces. Clés : {list}.", { list: svcParamKeys.join(", ") }),
      }
    case "usage":
      return { label: t("Rôle") }
    case "selector":
      return { label: t("Partie comparée") }
    case "matchingType":
      return { label: t("Forme") }
    case "certificate":
      return { label: t("Données"), placeholder: "0b9f…", help: t("En hexadécimal : l'empreinte, ou le contenu entier. Le nom a la forme _443._tcp.www.") }
    case "algorithm":
      return { label: t("Type de clé") }
    case "fingerprintType":
      return { label: t("Type d'empreinte") }
    case "fingerprint":
      return { label: t("Empreinte"), placeholder: "0b9f…", help: t("En hexadécimal. Sur le serveur : ssh-keygen -r nom") }
    case "order":
      return { label: t("Ordre"), placeholder: "10" }
    case "naptrFlags":
      return { label: t("Drapeaux"), placeholder: "U" }
    case "service":
      return { label: t("Service"), placeholder: "E2U+sip" }
    case "regexp":
      return { label: t("Expression (facultatif)"), placeholder: "!^.*$!sip:info@maison.lan!" }
    case "replacement":
      return { label: t("Nom de remplacement"), placeholder: ".", help: t("Vide ou « . » si une expression est donnée : l'un ou l'autre.") }
    case "uri":
      return { label: t("Adresse web"), placeholder: "https://www.maison.lan/" }
  }
}

function emptyForm(type: RecordType): Form {
  return {
    name: "", type, ttl: "", viewId: "", split: false, ip: "", target: "", host: "", preference: "", exchange: "", text: "", strings: "", priority: "", weight: "",
    port: "", flags: "0", tag: "issue", value: "", params: "",
    usage: "3", selector: "1", matchingType: "1", certificate: "", algorithm: "4", fingerprintType: "2", fingerprint: "", order: "", naptrFlags: "",
    service: "", regexp: "", replacement: "", uri: "",
  }
}

function recordToForm(r: DnsRecord): Form {
  const f = emptyForm(r.type ?? "A")
  f.name = r.name ?? ""
  f.viewId = r.viewId ?? ""
  f.ttl = r.ttl === null || r.ttl === undefined ? "" : String(r.ttl)
  const required = fieldsByType[f.type] ?? []
  for (const k of allDataKeys) {
    const v = r.data?.[k]
    if (v !== undefined && v !== null) f[k] = String(v)
    // The server omits zero values (omitempty): a missing number of this type is 0.
    else if (numeric.includes(k) && required.includes(k)) f[k] = "0"
  }
  f.split = f.strings !== ""
  f.strings = txtLines(f.strings)
  return f
}

/** Fully qualified preview of the name typed in the form. */
function preview(name: string, zone: string) {
  const n = name.trim()
  const z = zone.replace(/\.$/, "")
  if (!n || n === "@") return `${z}.`
  if (n.endsWith(".")) return n
  if (n === z || n.endsWith("." + z)) return `${n}.`
  return `${n}.${z}.`
}

export function RecordDialog({
  zone,
  record,
  open,
  onOpenChange,
}: {
  zone: Zone
  /** null = new record */
  record: DnsRecord | null
  open: boolean
  onOpenChange: (o: boolean) => void
}) {
  const qc = useQueryClient()
  const views = useQuery({ ...dnsViewsQuery, enabled: open }).data?.items ?? []
  const zoneId = zone.id ?? ""
  const defaultType: RecordType = zone.kind === "reverse" ? "PTR" : "A"
  const [form, setForm] = React.useState<Form>(() => emptyForm(defaultType))
  const [local, setLocal] = React.useState<Record<string, string>>({})
  // Escape, click outside or "Annuler" on a modified form asks first.
  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: form })

  const save = useMutation({
    mutationFn: (body: RecordInput) =>
      record?.id
        ? api.put("/dns/zones/{id}/records/{rid}", { params: { id: zoneId, rid: record.id }, body })
        : api.post("/dns/zones/{id}/records", { params: { id: zoneId }, body }),
    meta: { silent: true },
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: qk.records(zoneId) })
      void qc.invalidateQueries({ queryKey: qk.zone(zoneId) })
      void qc.invalidateQueries({ queryKey: qk.zones, exact: true })
      toast.success(record ? t("Enregistrement modifié.") : t("Enregistrement {name} ajouté.", { name: r.fqdn ?? r.name ?? "" }))
      onOpenChange(false)
    },
  })

  React.useEffect(() => {
    if (open) {
      setForm(record ? recordToForm(record) : emptyForm(defaultType))
      setLocal({})
      save.reset()
    }
  }, [open])

  const set = <K extends keyof Form>(k: K, v: Form[K]) => {
    setForm((f) => ({ ...f, [k]: v }))
    // Local errors: the edited field's one goes away; a new type means other fields, so all of them.
    const key = k === "name" || k === "type" || k === "ttl" || k === "viewId" ? k : `data.${k}`
    setLocal((l) => {
      if (k === "type") return Object.keys(l).length ? {} : l
      if (!(key in l)) return l
      const next = { ...l }
      delete next[key]
      return next
    })
    // A server error is about the old values: hide it once the user edits.
    if (save.isError) save.reset()
  }
  const err = (k: string) => local[k] ?? fieldError(save.error, k)
  const fields: DataKey[] = form.type === "TXT" && form.split ? ["strings"] : fieldsByType[form.type]
  // The text and the strings of a TXT are two ways to write the same thing: the one shown follows the other.
  const setSplit = (split: boolean) => {
    setForm((f) => {
      const text = txtText(f.strings)
      if (!split) return { ...f, split, text }
      return { ...f, split, strings: f.text === text ? f.strings : txtLines(quoteTxt(f.text)) }
    })
    setLocal({})
    if (save.isError) save.reset()
  }
  const known = ["name", "type", "ttl", "viewId", ...fields.map((k) => `data.${k}`), ...(form.type === "TXT" ? ["data.strings"] : [])]

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const errors: Record<string, string> = {}
    const data: RecordData = {}
    for (const k of fields) {
      if (k === "text") {
        // May be empty. The server keeps the strings of a text that did not change: to join them, it is sent as one.
        if (record?.type === "TXT" && record.data?.strings) data.strings = quoteTxt(form.text)
        else data.text = form.text
        continue
      }
      if (k === "strings") {
        data.strings = txtStrings(form.strings)
        if (!data.strings) errors["data.strings"] = t("Obligatoire.")
        continue
      }
      const raw = form[k].trim()
      if (!raw) {
        if (!optional.includes(k)) errors[`data.${k}`] = t("Obligatoire.")
        continue
      }
      if (numeric.includes(k)) {
        const n = Number(raw)
        if (!Number.isInteger(n) || n < 0 || n > 65535) errors[`data.${k}`] = t("Nombre entre 0 et 65535.")
        else if (k === "flags" && n !== 0 && n !== 128) errors[`data.${k}`] = t("0 ou 128.")
        else (data as Record<string, number>)[k] = n
      } else {
        ;(data as Record<string, string>)[k] = raw
      }
    }
    if (form.type === "A" && data.ip && !isIPv4(data.ip)) errors["data.ip"] = t("Adresse IPv4 non valide (ex. : 192.168.1.10).")
    if (form.type === "AAAA" && data.ip && !isIPv6(data.ip)) errors["data.ip"] = t("Adresse IPv6 non valide (ex. : fd00::10).")
    if ((form.type === "HTTPS" || form.type === "SVCB") && data.priority === 0 && data.params)
      errors["data.params"] = t("Pas de paramètres en mode alias (priorité 0).")
    let ttl: number | null = null
    if (form.ttl.trim()) {
      const n = Number(form.ttl)
      // Same bound as the server (internal/dnsconf/records.go): 0 to 2^31 − 1.
      if (!Number.isInteger(n) || n < 0 || n > 2147483647) errors.ttl = t("Nombre de secondes entier, entre 0 et 2 147 483 647.")
      else ttl = n
    }
    setLocal(errors)
    if (Object.keys(errors).length) return
    save.mutate({ name: form.name.trim() || "@", type: form.type, ttl, data, viewId: viewTypes.includes(form.type) ? form.viewId : "" })
  }

  const zoneName = zone.name ?? ""
  const reverse = zone.kind === "reverse"
  const ttlNum = Number(form.ttl)

  return (
    <Dialog open={open} onOpenChange={requestOpenChange}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-lg">
        <form onSubmit={submit} className="space-y-4">
          <DialogHeader>
            <DialogTitle>{record ? t("Modifier l'enregistrement") : t("Ajouter un enregistrement")}</DialogTitle>
            <DialogDescription>{t("Zone {name}", { name: zoneName })}</DialogDescription>
          </DialogHeader>
          <div className="grid gap-4 sm:grid-cols-[1fr_9rem]">
            <Field
              label={t("Nom")}
              htmlFor="rec-name"
              help={
                <>
                  {reverse ? t("Fin de l'adresse, ex. : 10 pour …10. ") : t("@ = la zone elle-même. ")}
                  <span className="font-mono">{preview(form.name, zoneName)}</span>
                </>
              }
              error={err("name")}
            >
              <Input
                id="rec-name"
                autoFocus
                autoCapitalize="none"
                spellCheck={false}
                value={form.name}
                onChange={(e) => set("name", e.target.value)}
                placeholder="@"
              />
            </Field>
            <Field label={t("Type")} htmlFor="rec-type" error={err("type")}>
              <Select value={form.type} onValueChange={(v) => set("type", v as RecordType)}>
                <SelectTrigger id="rec-type" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {recordTypes.map((t) => (
                    <SelectItem key={t} value={t}>
                      {t}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          </div>
          <p className="-mt-2 text-xs text-muted-foreground">{recordTypeHelp[form.type]}</p>

          <div className={columns[form.type] ? `grid gap-4 ${columns[form.type]}` : "space-y-4"}>
            {fields.map((k) => {
              const meta = dataLabel(form.type, k)
              const wide = (form.type === "SRV" && k === "target") || long.includes(k)
              const choices = numberedChoices[k]
              return (
                <Field
                  key={`${form.type}-${k}`}
                  label={meta.label}
                  htmlFor={`rec-${k}`}
                  help={meta.help}
                  error={err(`data.${k}`) ?? (k === "text" ? err("data.strings") : undefined)}
                  className={wide ? "col-span-full" : undefined}
                >
                  {k === "flags" ? (
                    <Select value={form.flags} onValueChange={(v) => set("flags", v)}>
                      <SelectTrigger id={`rec-${k}`} className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="0">{t("0 (normal)")}</SelectItem>
                        <SelectItem value="128">{t("128 (critique)")}</SelectItem>
                      </SelectContent>
                    </Select>
                  ) : choices ? (
                    <Select value={form[k]} onValueChange={(v) => set(k, v)}>
                      <SelectTrigger id={`rec-${k}`} className="w-full">
                        <SelectValue placeholder={t("Choisir")} />
                      </SelectTrigger>
                      <SelectContent>
                        {choices.map((c) => (
                          <SelectItem key={c.value} value={c.value}>
                            {c.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  ) : k === "tag" ? (
                    <Select value={form.tag} onValueChange={(v) => set("tag", v)}>
                      <SelectTrigger id={`rec-${k}`} className="w-full">
                        <SelectValue placeholder={t("Choisir")} />
                      </SelectTrigger>
                      <SelectContent>
                        {caaTags.map((t) => (
                          <SelectItem key={t.value} value={t.value}>
                            {t.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  ) : k === "text" || k === "strings" || k === "certificate" ? (
                    <Textarea
                      id={`rec-${k}`}
                      rows={k === "certificate" ? 3 : 4}
                      className="font-mono text-sm"
                      spellCheck={false}
                      value={form[k]}
                      placeholder={meta.placeholder}
                      onChange={(e) => set(k, e.target.value)}
                    />
                  ) : (
                    <Input
                      id={`rec-${k}`}
                      inputMode={numeric.includes(k) ? "numeric" : undefined}
                      autoCapitalize="none"
                      spellCheck={false}
                      className={numeric.includes(k) ? undefined : "font-mono"}
                      value={form[k]}
                      placeholder={meta.placeholder}
                      onChange={(e) => set(k, e.target.value)}
                    />
                  )}
                </Field>
              )
            })}
            {form.type === "TXT" && (
              <div className="flex items-start gap-3">
                <Checkbox id="rec-split" checked={form.split} onCheckedChange={(v) => setSplit(v === true)} />
                <Label htmlFor="rec-split" className="flex flex-col items-start gap-0.5 font-normal">
                  <span>{t("Plusieurs chaînes séparées")}</span>
                  <span className="text-xs text-muted-foreground">
                    {t("Pour les services qui lisent chaque chaîne à part, comme l'annonce d'une imprimante.")}
                  </span>
                </Label>
              </div>
            )}
          </div>

          {viewTypes.includes(form.type) && (views.length > 0 || form.viewId) && (
            <Field
              label={t("Clients concernés")}
              htmlFor="rec-view"
              help={
                form.viewId
                  ? t("Ces clients reçoivent les adresses de leur vue, jamais celles de tous les réseaux. Les autres clients ne voient pas cet enregistrement.")
                  : t("Un enregistrement réservé à une vue remplace celui-ci pour ses clients.")
              }
              error={err("viewId")}
            >
              <Select value={form.viewId || everyone} onValueChange={(v) => set("viewId", v === everyone ? "" : v)}>
                <SelectTrigger id="rec-view" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={everyone}>{t("Tous les réseaux")}</SelectItem>
                  {views.map((v) => (
                    <SelectItem key={v.id} value={v.id ?? ""}>
                      {t("Vue {name}", { name: v.name ?? "" })}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          )}
          <Field
            label={t("TTL (secondes, facultatif)")}
            htmlFor="rec-ttl"
            help={
              form.ttl.trim() && Number.isFinite(ttlNum)
                ? `= ${humanDuration(ttlNum)}`
                : t("Vide = TTL par défaut de la zone ({n} s).", { n: zone.ttl ?? 3600 })
            }
            error={err("ttl")}
          >
            <Input
              id="rec-ttl"
              inputMode="numeric"
              value={form.ttl}
              placeholder={t("défaut ({n})", { n: zone.ttl ?? 3600 })}
              onChange={(e) => set("ttl", e.target.value)}
            />
          </Field>
          <FormError message={formError(save.error, known)} />
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => requestOpenChange(false)}>
              {t("Annuler")}
            </Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {record ? t("Enregistrer") : t("Ajouter")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
