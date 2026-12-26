import * as React from "react"
import { ArrowDown, ArrowUp, Plus, Sparkles, X } from "lucide-react"
import type { DhcpClass, DhcpOption, DhcpOptionType } from "@/api/types"
import { Field } from "@/components/form-field"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { checkOptionValue, optionTypes, reservedOptionMessage } from "@/lib/dhcp"
import { t } from "@/lib/i18n"
import { isIPv4 } from "@/lib/net"

/*
 * Network boot (PXE) settings shared by the scope dialog, its client classes
 * and the reservation dialog: boot server, boot file and custom options.
 */

export type OptionRow = { code: string; type: DhcpOptionType; value: string }

export const toOptionRows = (list?: DhcpOption[] | null): OptionRow[] =>
  (list ?? []).map((o) => ({ code: String(o.code), type: o.type, value: o.value }))

/** Drops empty rows (before validation, so error indexes match what is sent). */
export const cleanOptionRows = (rows: OptionRow[]) => rows.filter((o) => o.code.trim() || o.value.trim())

/** The value goes as it is: the server ignores the spaces around it, and saving a scope must not change its options. */
export const toOptions = (rows: OptionRow[]): DhcpOption[] =>
  rows.map((o) => ({ code: Number(o.code), type: o.type, value: o.value }))

/** Client-side mirror of the option checks (dhcpconf.validateOptions); keys like "options[0].code". */
export function checkOptionRows(prefix: string, rows: OptionRow[], e: Record<string, string>) {
  const seen = new Set<number>()
  rows.forEach((o, i) => {
    const c = Number(o.code)
    if (!/^\d+$/.test(o.code.trim()) || c < 1 || c > 254) e[`${prefix}[${i}].code`] = t("Code entre 1 et 254.")
    else if (reservedOptionMessage(c)) e[`${prefix}[${i}].code`] = reservedOptionMessage(c)!
    else if (seen.has(c)) e[`${prefix}[${i}].code`] = t("Option en double.")
    seen.add(c)
    const m = checkOptionValue(o.type, o.value)
    if (m) e[`${prefix}[${i}].value`] = m
  })
}

/** Boot server and boot file checks (dhcpconf.validateBoot); keyPrefix is "" or "classes[0].". */
export function checkBoot(keyPrefix: string, nextServer: string, bootFile: string, e: Record<string, string>) {
  if (nextServer.trim() && !isIPv4(nextServer.trim())) e[`${keyPrefix}nextServer`] = t("Adresse IPv4 non valide.")
  const f = bootFile.trim()
  if (f.length > 127 || /[^\x20-\x7e]/.test(f)) e[`${keyPrefix}bootFile`] = t("127 caractères au plus, sans accents.")
}

type Err = (k: string) => string | undefined

function FieldError({ message }: { message?: string }) {
  if (!message) return null
  return (
    <p data-slot="field-error" className="text-sm text-destructive">
      {message}
    </p>
  )
}

/** Editable list of custom options; error keys are `${prefix}[i].code|value`. */
export function OptionRowsEditor({
  rows,
  onChange,
  err,
  prefix,
  label = t("Option"),
}: {
  rows: OptionRow[]
  onChange: (rows: OptionRow[]) => void
  err: Err
  prefix: string
  label?: string
}) {
  const update = (i: number, patch: Partial<OptionRow>) => onChange(rows.map((o, j) => (j === i ? { ...o, ...patch } : o)))
  return (
    <div className="space-y-2">
      {rows.length > 0 && (
        <div className="space-y-2">
          <div className="hidden grid-cols-[5rem_10rem_1fr_2rem] gap-2 text-xs text-muted-foreground sm:grid">
            <span>{t("Code")}</span>
            <span>{t("Type")}</span>
            <span>{t("Valeur")}</span>
          </div>
          {rows.map((o, i) => {
            const codeErr = err(`${prefix}[${i}].code`)
            const valueErr = err(`${prefix}[${i}].value`) ?? err(`${prefix}[${i}].type`) ?? err(`${prefix}[${i}]`)
            const reserved = /^\d+$/.test(o.code.trim()) ? reservedOptionMessage(Number(o.code)) : undefined
            const ph = optionTypes.find((t) => t.value === o.type)?.placeholder
            return (
              <div key={i} className="space-y-1 rounded-lg border p-2 sm:rounded-none sm:border-0 sm:p-0">
                <div className="grid grid-cols-[5rem_1fr_2rem] gap-2 sm:grid-cols-[5rem_10rem_1fr_2rem]">
                  <Input
                    aria-label={t("{label} {n} : code", { label, n: i + 1 })}
                    inputMode="numeric"
                    value={o.code}
                    aria-invalid={!!codeErr || undefined}
                    onChange={(e) => update(i, { code: e.target.value })}
                    placeholder="66"
                  />
                  <Select value={o.type} onValueChange={(v) => update(i, { type: v as DhcpOptionType })}>
                    <SelectTrigger aria-label={t("{label} {n} : type", { label, n: i + 1 })} className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {optionTypes.map((t) => (
                        <SelectItem key={t.value} value={t.value}>
                          {t.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Input
                    aria-label={t("{label} {n} : valeur", { label, n: i + 1 })}
                    className="col-span-2 font-mono max-sm:order-last sm:col-span-1"
                    value={o.value}
                    aria-invalid={!!valueErr || undefined}
                    onChange={(e) => update(i, { value: e.target.value })}
                    placeholder={ph}
                  />
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={t("Retirer l'option")}
                    className="self-center text-muted-foreground hover:text-destructive"
                    onClick={() => onChange(rows.filter((_, j) => j !== i))}
                  >
                    <X />
                  </Button>
                </div>
                <FieldError message={codeErr} />
                <FieldError message={valueErr} />
                {reserved && !codeErr && <p className="text-sm text-destructive">{reserved}</p>}
              </div>
            )
          })}
        </div>
      )}
      <FieldError message={err(prefix)} />
      <Button type="button" variant="outline" size="sm" onClick={() => onChange([...rows, { code: "", type: "string", value: "" }])}>
        <Plus /> {t("Ajouter une option")}
      </Button>
    </div>
  )
}

/** Boot server and boot file inputs; keyPrefix is "" or "classes[0].". */
export function BootFields({
  idPrefix,
  keyPrefix = "",
  nextServer,
  bootFile,
  onChange,
  err,
  serverHelp = t("Serveur TFTP ou HTTP qui fournit le fichier (champ siaddr). Vide : ce serveur."),
}: {
  idPrefix: string
  keyPrefix?: string
  nextServer: string
  bootFile: string
  onChange: (patch: { nextServer?: string; bootFile?: string }) => void
  err: Err
  serverHelp?: string
}) {
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      <Field label={t("Serveur de démarrage")} htmlFor={`${idPrefix}-next`} error={err(`${keyPrefix}nextServer`)} help={serverHelp}>
        <Input
          id={`${idPrefix}-next`}
          className="font-mono"
          value={nextServer}
          onChange={(e) => onChange({ nextServer: e.target.value })}
          placeholder="192.168.20.5"
        />
      </Field>
      <Field
        label={t("Fichier de démarrage")}
        htmlFor={`${idPrefix}-file`}
        error={err(`${keyPrefix}bootFile`)}
        help={t("Nom du fichier (champ file, et option 67 si le client la demande).")}
      >
        <Input
          id={`${idPrefix}-file`}
          className="font-mono"
          autoCapitalize="none"
          spellCheck={false}
          value={bootFile}
          onChange={(e) => onChange({ bootFile: e.target.value })}
          placeholder="ipxe.efi"
        />
      </Field>
    </div>
  )
}

// ---- client classes ----

export type ClassRow = {
  name: string
  vendorClass: string
  userClass: string
  arch: number[]
  macPrefix: string
  nextServer: string
  bootFile: string
  options: OptionRow[]
}

/** Client architectures (option 93, RFC 4578) offered as checkboxes. */
export const archChoices: { value: number; label: string }[] = [
  { value: 0, label: t("BIOS (PC classique)") },
  { value: 6, label: t("UEFI 32 bits") },
  { value: 7, label: "UEFI x64 (code 7)" },
  { value: 9, label: "UEFI x64 (code 9)" },
  { value: 11, label: "UEFI ARM64" },
  { value: 16, label: t("UEFI x64 par HTTP") },
  { value: 19, label: t("UEFI ARM64 par HTTP") },
]

export const toClassRows = (list?: DhcpClass[] | null): ClassRow[] =>
  (list ?? []).map((c) => ({
    name: c.name ?? "",
    vendorClass: c.vendorClass ?? "",
    userClass: c.userClass ?? "",
    arch: c.arch ?? [],
    macPrefix: c.macPrefix ?? "",
    nextServer: c.nextServer ?? "",
    bootFile: c.bootFile ?? "",
    options: toOptionRows(c.options),
  }))

export const cleanClassRows = (rows: ClassRow[]): ClassRow[] => rows.map((c) => ({ ...c, options: cleanOptionRows(c.options) }))

export const toClasses = (rows: ClassRow[]): DhcpClass[] =>
  rows.map((c) => ({
    name: c.name.trim(),
    vendorClass: c.vendorClass.trim(),
    userClass: c.userClass.trim(),
    arch: c.arch,
    macPrefix: c.macPrefix.trim(),
    nextServer: c.nextServer.trim(),
    bootFile: c.bootFile.trim(),
    options: toOptions(c.options),
  }))

/** Client-side mirror of dhcpconf.validateClasses. */
export function checkClasses(rows: ClassRow[], e: Record<string, string>) {
  if (rows.length > 32) e.classes = t("32 classes au plus.")
  const names = new Set<string>()
  rows.forEach((c, i) => {
    const p = `classes[${i}].`
    const name = c.name.trim()
    if (!name || name.length > 64) e[`${p}name`] = t("Nom obligatoire (64 caractères au plus).")
    else if (names.has(name.toLowerCase())) e[`${p}name`] = t("Une autre classe porte ce nom.")
    names.add(name.toLowerCase())
    const mac = c.macPrefix.trim()
    if (mac && !/^[0-9a-fA-F]{2}([:-]?[0-9a-fA-F]{2}){0,5}$/.test(mac)) e[`${p}macPrefix`] = t("Début d'adresse MAC, ex. : 00:11:22.")
    if (!c.vendorClass.trim() && !c.userClass.trim() && c.arch.length === 0 && !mac)
      e[`${p}vendorClass`] = t("Choisissez au moins un critère.")
    checkBoot(p, c.nextServer, c.bootFile, e)
    checkOptionRows(`${p}options`, c.options, e)
    if (!c.nextServer.trim() && !c.bootFile.trim() && c.options.length === 0 && !e[`${p}bootFile`])
      e[`${p}bootFile`] = t("La classe ne change rien : indiquez au moins un fichier, un serveur ou une option.")
  })
}

const emptyClass = (): ClassRow => ({
  name: "",
  vendorClass: "",
  userClass: "",
  arch: [],
  macPrefix: "",
  nextServer: "",
  bootFile: "",
  options: [],
})

/** Ready-made PXE classes for a boot server (TFTP + HTTP on the same host, iPXE style). */
function pxePresets(server: string): { key: string; label: string; help: string; classes: ClassRow[] }[] {
  const s = server.trim()
  const http = `http://${s || "serveur"}`
  const pxe = (name: string, arch: number[], bootFile: string): ClassRow => ({
    ...emptyClass(),
    name,
    vendorClass: "PXEClient",
    arch,
    nextServer: s,
    bootFile,
  })
  return [
    {
      key: "ipxe",
      label: t("BIOS et UEFI avec iPXE (conseillé)"),
      help: t("iPXE déjà chargé : script ; BIOS : undionly.kpxe ; UEFI x64 : ipxe.efi"),
      classes: [
        { ...emptyClass(), name: t("iPXE (déjà chargé)"), userClass: "iPXE", bootFile: `${http}/boot.ipxe` },
        pxe("PXE BIOS", [0], "undionly.kpxe"),
        pxe("PXE UEFI x64", [7, 9], "ipxe.efi"),
      ],
    },
    { key: "bios", label: t("PXE BIOS seul"), help: "undionly.kpxe", classes: [pxe("PXE BIOS", [0], "undionly.kpxe")] },
    { key: "uefi", label: t("PXE UEFI x64 seul"), help: "ipxe.efi", classes: [pxe("PXE UEFI x64", [7, 9], "ipxe.efi")] },
    { key: "arm", label: "PXE UEFI ARM64", help: t("snp.efi (iPXE pour ARM64)"), classes: [pxe("PXE UEFI ARM64", [11], "snp.efi")] },
    {
      key: "http",
      label: t("Démarrage HTTP UEFI"),
      help: t("Fichier donné par une adresse web"),
      classes: [
        {
          ...emptyClass(),
          name: "HTTP UEFI",
          vendorClass: "HTTPClient",
          arch: [16, 19],
          bootFile: `${http}/ipxe.efi`,
          // UEFI HTTP boot only accepts an answer that names itself HTTPClient.
          options: [{ code: "60", type: "string", value: "HTTPClient" }],
        },
      ],
    },
  ]
}

function PresetPicker({ onPick, defaultServer }: { onPick: (rows: ClassRow[]) => void; defaultServer?: string }) {
  const [open, setOpen] = React.useState(false)
  const [server, setServer] = React.useState("")
  React.useEffect(() => {
    if (open) setServer((v) => v || defaultServer || "")
  }, [open])
  const bad = !!server.trim() && !isIPv4(server.trim())
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button type="button" variant="outline" size="sm">
          <Sparkles /> {t("Préréglage PXE")}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-80 space-y-3">
        <Field
          label={t("Serveur de démarrage (TFTP / HTTP)")}
          htmlFor="pxe-server"
          error={bad ? t("Adresse IPv4 non valide.") : undefined}
          help={t("Adresse du serveur qui fournit les fichiers iPXE.")}
        >
          <Input id="pxe-server" className="font-mono" value={server} onChange={(e) => setServer(e.target.value)} placeholder="192.168.20.5" />
        </Field>
        <div className="space-y-1">
          {pxePresets(server).map((p) => (
            <button
              key={p.key}
              type="button"
              disabled={bad || !server.trim()}
              className="flex w-full flex-col rounded-md px-2 py-1.5 text-left text-sm hover:bg-accent disabled:pointer-events-none disabled:opacity-50"
              onClick={() => {
                onPick(p.classes)
                setOpen(false)
              }}
            >
              <span className="font-medium">{p.label}</span>
              <span className="text-xs text-muted-foreground">{p.help}</span>
            </button>
          ))}
        </div>
        <p className="text-xs text-muted-foreground">{t("Les classes sont ajoutées à la fin de la liste : vérifiez les noms de fichiers.")}</p>
      </PopoverContent>
    </Popover>
  )
}

/** Ordered list of client classes of a scope (first match wins). */
export function ClassesEditor({
  rows,
  onChange,
  err,
  defaultServer,
}: {
  rows: ClassRow[]
  onChange: (rows: ClassRow[]) => void
  err: Err
  defaultServer?: string
}) {
  const update = (i: number, patch: Partial<ClassRow>) => onChange(rows.map((c, j) => (j === i ? { ...c, ...patch } : c)))
  const move = (i: number, d: number) => {
    const next = [...rows]
    ;[next[i], next[i + d]] = [next[i + d], next[i]]
    onChange(next)
  }
  return (
    <div className="space-y-3">
      {rows.map((c, i) => {
        const p = `classes[${i}].`
        return (
          <div key={i} className="space-y-3 rounded-lg border p-3">
            <div className="flex items-start gap-2">
              <span className="mt-2 w-6 shrink-0 text-sm text-muted-foreground tabular-nums">{i + 1}.</span>
              <div className="min-w-0 flex-1">
                <Field label={t("Nom")} htmlFor={`cl-${i}-name`} error={err(`${p}name`)}>
                  <Input id={`cl-${i}-name`} value={c.name} onChange={(e) => update(i, { name: e.target.value })} placeholder="PXE UEFI x64" />
                </Field>
              </div>
              <div className="mt-6 flex shrink-0 gap-0.5">
                <Button type="button" variant="ghost" size="icon-sm" aria-label={t("Monter la classe")} disabled={i === 0} onClick={() => move(i, -1)}>
                  <ArrowUp />
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  aria-label={t("Descendre la classe")}
                  disabled={i === rows.length - 1}
                  onClick={() => move(i, 1)}
                >
                  <ArrowDown />
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  aria-label={t("Retirer la classe")}
                  className="text-muted-foreground hover:text-destructive"
                  onClick={() => onChange(rows.filter((_, j) => j !== i))}
                >
                  <X />
                </Button>
              </div>
            </div>

            <p className="text-xs font-medium text-muted-foreground">{t("Le client doit envoyer (tous les critères remplis) :")}</p>
            <div className="grid gap-4 sm:grid-cols-3">
              <Field label={t("Classe fournisseur (60)")} htmlFor={`cl-${i}-vc`} error={err(`${p}vendorClass`)} help={t("Début du texte, ex. : PXEClient.")}>
                <Input
                  id={`cl-${i}-vc`}
                  className="font-mono"
                  value={c.vendorClass}
                  onChange={(e) => update(i, { vendorClass: e.target.value })}
                  placeholder="PXEClient"
                />
              </Field>
              <Field label={t("Classe utilisateur (77)")} htmlFor={`cl-${i}-uc`} error={err(`${p}userClass`)} help={t("Ex. : iPXE.")}>
                <Input
                  id={`cl-${i}-uc`}
                  className="font-mono"
                  value={c.userClass}
                  onChange={(e) => update(i, { userClass: e.target.value })}
                  placeholder="iPXE"
                />
              </Field>
              <Field label={t("Début de MAC")} htmlFor={`cl-${i}-mac`} error={err(`${p}macPrefix`)} help={t("Facultatif, ex. : 00:11:22.")}>
                <Input
                  id={`cl-${i}-mac`}
                  className="font-mono"
                  value={c.macPrefix}
                  onChange={(e) => update(i, { macPrefix: e.target.value })}
                  placeholder="00:11:22"
                />
              </Field>
            </div>
            <fieldset className="space-y-1.5">
              <legend className="text-sm font-medium">{t("Architecture (93)")}</legend>
              <div className="flex flex-wrap gap-x-4 gap-y-1.5">
                {archChoices.map((a) => (
                  <label key={a.value} className="flex items-center gap-1.5 text-sm">
                    <Checkbox
                      checked={c.arch.includes(a.value)}
                      onCheckedChange={(v) =>
                        update(i, { arch: v === true ? [...c.arch, a.value].sort((x, y) => x - y) : c.arch.filter((x) => x !== a.value) })
                      }
                    />
                    {a.label}
                  </label>
                ))}
                {c.arch
                  .filter((x) => !archChoices.some((a) => a.value === x))
                  .map((x) => (
                    <span key={x} className="text-sm text-muted-foreground">
                      code {x}
                    </span>
                  ))}
              </div>
              <FieldError message={err(`${p}arch`)} />
            </fieldset>

            <p className="text-xs font-medium text-muted-foreground">{t("Il reçoit à la place des réglages de l'étendue :")}</p>
            <BootFields
              idPrefix={`cl-${i}`}
              keyPrefix={p}
              nextServer={c.nextServer}
              bootFile={c.bootFile}
              onChange={(patch) => update(i, patch)}
              err={err}
              serverHelp={t("Vide : celui de l'étendue.")}
            />
            <OptionRowsEditor rows={c.options} onChange={(options) => update(i, { options })} err={err} prefix={`${p}options`} />
          </div>
        )
      })}
      <FieldError message={err("classes")} />
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" size="sm" onClick={() => onChange([...rows, emptyClass()])}>
          <Plus /> {t("Ajouter une classe")}
        </Button>
        <PresetPicker defaultServer={defaultServer} onPick={(list) => onChange([...rows, ...list])} />
      </div>
    </div>
  )
}
