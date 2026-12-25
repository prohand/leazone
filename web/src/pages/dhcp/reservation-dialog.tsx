import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ChevronRight, Loader2, Sparkles, TriangleAlert } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { leasesQuery, qk, reservationsQuery, scopesQuery } from "@/api/queries"
import type { Reservation, ReservationInput } from "@/api/types"
import { Field, FormError } from "@/components/form-field"
import { Button } from "@/components/ui/button"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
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
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { usePermissions } from "@/hooks/use-cluster"
import { ipToInt, net4String, netHostContains, normalizeClientId, normalizeMac, parseNet4, withFreeIp } from "@/lib/dhcp"
import { errorMessage, fieldError, formError } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { isIPv4 } from "@/lib/net"
import { cn } from "@/lib/utils"
import {
  BootFields,
  checkBoot,
  checkOptionRows,
  cleanOptionRows,
  OptionRowsEditor,
  toOptionRows,
  toOptions,
  type OptionRow,
} from "./dhcp-boot"

type Form = {
  scopeId: string
  /** "both": MAC and client id together (e.g. a reservation converted from a lease). */
  by: "mac" | "clientId" | "both"
  mac: string
  clientId: string
  ip: string
  hostname: string
  description: string
  nextServer: string
  bootFile: string
  options: OptionRow[]
}

const known = (k: string) =>
  ["scopeId", "mac", "clientId", "ip", "hostname", "description", "nextServer", "bootFile", "options"].includes(k) ||
  /^options\[\d+\]/.test(k)

export function ReservationDialog({
  open,
  onOpenChange,
  reservation,
  defaultScopeId,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  /** null = new reservation */
  reservation: Reservation | null
  defaultScopeId?: string
}) {
  const qc = useQueryClient()
  const scopes = useQuery({ ...scopesQuery, enabled: open })
  const [form, setForm] = React.useState<Form>({
    scopeId: "",
    by: "mac",
    mac: "",
    clientId: "",
    ip: "",
    hostname: "",
    description: "",
    nextServer: "",
    bootFile: "",
    options: [],
  })
  const [local, setLocal] = React.useState<Record<string, string>>({})
  const [bootOpen, setBootOpen] = React.useState(false)
  // Boot settings and options decide what the client boots: config.write
  // only (the server refuses them otherwise).
  const canBoot = usePermissions().allowed("config.write")
  // Leases and reservations of the scope: warn when the typed address is already used.
  const leases = useQuery({ ...leasesQuery({ scope: form.scopeId || undefined }), enabled: open && !!form.scopeId })
  const siblings = useQuery({ ...reservationsQuery(form.scopeId || undefined), enabled: open && !!form.scopeId })
  // A late answer belongs to the scope and to the opening of the dialog it was asked for.
  const opening = React.useRef(0)
  const nextFree = useMutation({
    mutationFn: (v: { scopeId: string; opening: number }) => api.get("/dhcp/scopes/{id}/next-free-ip", { params: { id: v.scopeId } }),
    meta: { silent: true },
    onSuccess: (r, v) => {
      if (v.opening !== opening.current) return
      setForm((f) => withFreeIp(f, v.scopeId, r.ip))
      clearLocal(["ip"])
    },
  })
  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: form })

  const save = useMutation({
    mutationFn: (body: ReservationInput) =>
      reservation?.id
        ? api.put("/dhcp/reservations/{id}", { params: { id: reservation.id }, body })
        : api.post("/dhcp/reservations", { body }),
    meta: { silent: true },
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: qk.dhcp })
      void qc.invalidateQueries({ queryKey: qk.vlans })
      toast.success(reservation ? t("Réservation modifiée.") : t("{ip} réservée.", { ip: r.ip ?? "" }))
      onOpenChange(false)
    },
  })

  React.useEffect(() => {
    opening.current++
    if (!open) return
    const r = reservation
    setForm({
      scopeId: r?.scopeId ?? defaultScopeId ?? "",
      by: r?.mac && r.clientId ? "both" : r && !r.mac && r.clientId ? "clientId" : "mac",
      mac: r?.mac ?? "",
      clientId: r?.clientId ?? "",
      ip: r?.ip ?? "",
      hostname: r?.hostname ?? "",
      description: r?.description ?? "",
      nextServer: r?.nextServer ?? "",
      bootFile: r?.bootFile ?? "",
      options: toOptionRows(r?.options),
    })
    setLocal({})
    setBootOpen(!!(r?.nextServer || r?.bootFile || (r?.options ?? []).length > 0))
    save.reset()
    nextFree.reset()
    // Reset only when the dialog opens.
  }, [open])

  // A single scope: pick it.
  const items = scopes.data?.items ?? []
  React.useEffect(() => {
    if (open && !form.scopeId && items.length === 1) setForm((f) => ({ ...f, scopeId: items[0].id ?? "" }))
  }, [open, items.length])

  // Editing a field hides its client-side error (and those of its list items).
  const clearLocal = (keys: string[]) =>
    setLocal((l) => {
      const hit = (k: string) => keys.some((p) => k === p || k.startsWith(`${p}[`))
      return Object.keys(l).some(hit) ? Object.fromEntries(Object.entries(l).filter(([k]) => !hit(k))) : l
    })
  const set = (patch: Partial<Form>) => {
    setForm((f) => ({ ...f, ...patch }))
    clearLocal(Object.keys(patch).flatMap((k) => (k === "by" ? ["mac", "clientId"] : [k])))
    // The server names the options by their place, which changes with the list.
    if (patch.options && save.isError) save.reset()
    if (patch.scopeId !== undefined) nextFree.reset()
  }
  const err = (k: string) => local[k] ?? fieldError(save.error, k)
  const scope = items.find((s) => s.id === form.scopeId)
  // A reservation with both a MAC and a client id (converted from a lease) keeps both unless the user picks one.
  const hadBoth = !!reservation?.mac && !!reservation?.clientId
  const net = parseNet4(scope?.network ?? "")

  const inRange = (ip: string) => {
    const v = ipToInt(ip)
    const a = ipToInt(scope?.rangeStart ?? "")
    const b = ipToInt(scope?.rangeEnd ?? "")
    return v !== null && a !== null && b !== null && v >= a && v <= b
  }

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const errors: Record<string, string> = {}
    if (!form.scopeId) errors.scopeId = t("Choisissez une étendue.")
    const useMac = form.by !== "clientId"
    const useClientId = form.by !== "mac"
    let mac = ""
    const clientId = useClientId ? normalizeClientId(form.clientId) : ""
    if (useMac) {
      const m = normalizeMac(form.mac)
      if (!m) errors.mac = t("Adresse MAC non valide (ex. : aa:bb:cc:dd:ee:ff).")
      else mac = m
    }
    if (clientId === null) {
      errors.clientId = t("Identifiant en hexadécimal (ex. : 01:aa:bb:cc:dd:ee:ff).")
    }
    const ip = form.ip.trim()
    if (!isIPv4(ip)) errors.ip = t("Adresse IPv4 non valide.")
    else if (net && !netHostContains(net, ip)) errors.ip = t("L'adresse doit être dans {n} (ni l'adresse du réseau, ni le broadcast).", { n: net4String(net) })
    else if (scope?.gateway && ip === scope.gateway) errors.ip = t("C'est l'adresse de la passerelle.")
    if (form.hostname.trim() && !/^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(form.hostname.trim()))
      errors.hostname = t("Lettres, chiffres et tirets seulement (ex. : imprimante-rdc).")
    const options = cleanOptionRows(form.options)
    checkBoot("", form.nextServer, form.bootFile, errors)
    checkOptionRows("options", options, errors)
    setLocal(errors)
    if (Object.keys(errors).some((k) => k === "nextServer" || k === "bootFile" || k.startsWith("options"))) setBootOpen(true)
    if (Object.keys(errors).length > 0) return
    if (mac) set({ mac })
    if (options.length !== form.options.length) set({ options })
    save.mutate({
      scopeId: form.scopeId,
      mac: useMac ? mac : "",
      clientId: clientId ?? "",
      ip,
      hostname: form.hostname.trim(),
      description: form.description.trim(),
      nextServer: form.nextServer.trim(),
      bootFile: form.bootFile.trim(),
      options: toOptions(options),
    })
  }

  // The typed address is held by another device, or already reserved.
  const typedIp = form.ip.trim()
  const myMac = normalizeMac(form.mac) ?? ""
  const myClientId = normalizeClientId(form.clientId) ?? ""
  const conflict = React.useMemo(() => {
    if (!isIPv4(typedIp)) return undefined
    const other = (siblings.data?.items ?? []).find((x) => x.ip === typedIp && x.id !== reservation?.id)
    if (other) return t("Déjà réservée pour {n}.", { n: other.hostname || other.mac || other.clientId || "" })
    const l = (leases.data?.items ?? []).find(
      (x) =>
        x.ip === typedIp &&
        (x.state === "bound" || x.state === "offered" || x.state === "declined") &&
        !(form.by !== "clientId" && myMac && x.mac === myMac) &&
        !(form.by !== "mac" && myClientId && x.clientId === myClientId),
    )
    if (!l) return undefined
    if (l.state === "declined") return t("Cette adresse est en conflit sur le réseau (un appareil l'utilise sans bail).")
    return t("Utilisée en ce moment par {n}. Cet appareil la perdra à son prochain renouvellement.", {
      n: l.hostname ? `${l.hostname} (${l.mac})` : (l.mac ?? ""),
    })
  }, [typedIp, siblings.data, leases.data, reservation?.id, myMac, form.by, myClientId])

  const ipHint = scope
    ? t("Dans {net}. Plage dynamique : {a} – {b}. Une adresse hors de la plage évite toute confusion.", {
        net: scope.network ?? "",
        a: scope.rangeStart ?? "",
        b: scope.rangeEnd ?? "",
      })
    : t("Choisissez d'abord l'étendue.")

  return (
    <Dialog open={open} onOpenChange={requestOpenChange}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-lg">
        <form onSubmit={submit} className="space-y-4" noValidate>
          <DialogHeader>
            <DialogTitle>{reservation ? t("Modifier la réservation") : t("Nouvelle réservation")}</DialogTitle>
            <DialogDescription>{t("Un appareil reçoit toujours la même adresse IP.")}</DialogDescription>
          </DialogHeader>

          <Field label={t("Étendue")} htmlFor="rs-scope" error={err("scopeId")}>
            <Select value={form.scopeId} onValueChange={(v) => set({ scopeId: v })}>
              <SelectTrigger id="rs-scope" className="w-full">
                <SelectValue placeholder={scopes.isPending ? t("Chargement…") : t("Choisir une étendue")} />
              </SelectTrigger>
              <SelectContent>
                {items.map((s) => (
                  <SelectItem key={s.id} value={s.id ?? ""}>
                    {s.name} <span className="font-mono text-xs text-muted-foreground">{s.network}</span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>

          <div className="space-y-2">
            <Label id="rs-by-label">{t("Identifier l'appareil par")}</Label>
            <RadioGroup
              aria-labelledby="rs-by-label"
              value={form.by}
              onValueChange={(v) => set({ by: v as Form["by"] })}
              className="flex flex-wrap gap-4"
            >
              <label className="flex items-center gap-2 text-sm">
                <RadioGroupItem value="mac" /> {t("Adresse MAC")}
              </label>
              <label className="flex items-center gap-2 text-sm">
                <RadioGroupItem value="clientId" /> {t("Identifiant client (option 61)")}
              </label>
              {hadBoth && (
                <label className="flex items-center gap-2 text-sm">
                  <RadioGroupItem value="both" /> {t("Les deux")}
                </label>
              )}
            </RadioGroup>
            {form.by === "both" && (
              <p className="text-xs text-muted-foreground">{t("L'appareil est reconnu par son adresse MAC ou par son identifiant client.")}</p>
            )}
          </div>

          {form.by !== "clientId" && (
            <Field label={t("Adresse MAC")} htmlFor="rs-mac" error={err("mac")} help={t("Tous les formats sont acceptés : aa-bb-cc…, AABBCC…")}>
              <Input
                id="rs-mac"
                className="font-mono"
                autoCapitalize="none"
                spellCheck={false}
                value={form.mac}
                onChange={(e) => set({ mac: e.target.value })}
                onBlur={() => {
                  const m = normalizeMac(form.mac)
                  if (m) set({ mac: m })
                }}
                placeholder="aa:bb:cc:dd:ee:ff"
              />
            </Field>
          )}
          {form.by !== "mac" && (
            <Field label={t("Identifiant client")} htmlFor="rs-cid" error={err("clientId")} help={t("En hexadécimal, tel qu'envoyé par l'appareil.")}>
              <Input
                id="rs-cid"
                className="font-mono"
                autoCapitalize="none"
                spellCheck={false}
                value={form.clientId}
                onChange={(e) => set({ clientId: e.target.value })}
                placeholder="01:aa:bb:cc:dd:ee:ff"
              />
            </Field>
          )}

          <Field label={t("Adresse IP")} htmlFor="rs-ip" error={err("ip")} help={ipHint}>
            <Input
              id="rs-ip"
              className="font-mono"
              value={form.ip}
              onChange={(e) => set({ ip: e.target.value })}
              placeholder={net ? `${scope?.network?.split(".").slice(0, 3).join(".")}.20` : "192.168.20.20"}
            />
            {scope && isIPv4(form.ip.trim()) && inRange(form.ip.trim()) && !err("ip") && (
              <p className="text-xs text-warning">{t("Cette adresse est dans la plage dynamique : elle ne sera plus donnée à d'autres.")}</p>
            )}
            {conflict && !err("ip") && (
              <p className="flex items-start gap-1.5 text-xs text-warning">
                <TriangleAlert className="mt-px size-3.5 shrink-0" />
                <span>{conflict}</span>
              </p>
            )}
            {scope && (
              <div className="flex flex-wrap items-center gap-x-2">
                <Button
                  type="button"
                  variant="link"
                  size="sm"
                  className="h-auto px-0 text-xs"
                  disabled={nextFree.isPending}
                  onClick={() => nextFree.mutate({ scopeId: form.scopeId, opening: opening.current })}
                >
                  {nextFree.isPending ? <Loader2 className="animate-spin" /> : <Sparkles />} {t("Prochaine IP libre")}
                </Button>
                {nextFree.data && !nextFree.data.ip && <span className="text-xs text-warning">{t("Plus aucune adresse libre dans ce réseau.")}</span>}
                {nextFree.data?.ip && nextFree.data.inRange && form.ip.trim() === nextFree.data.ip && (
                  <span className="text-xs text-muted-foreground">{t("Aucune adresse libre hors de la plage dynamique.")}</span>
                )}
                {nextFree.isError && <span className="text-xs text-destructive">{errorMessage(nextFree.error)}</span>}
              </div>
            )}
          </Field>

          <Field label={t("Nom d'hôte (facultatif)")} htmlFor="rs-host" error={err("hostname")} help={t("Utilisé pour le nom DNS automatique.")}>
            <Input
              id="rs-host"
              autoCapitalize="none"
              spellCheck={false}
              value={form.hostname}
              onChange={(e) => set({ hostname: e.target.value })}
              placeholder={t("imprimante-rdc")}
            />
          </Field>

          <Field label={t("Description (facultatif)")} htmlFor="rs-desc" error={err("description")}>
            <Textarea
              id="rs-desc"
              rows={2}
              value={form.description}
              onChange={(e) => set({ description: e.target.value })}
              placeholder={t("Imprimante du rez-de-chaussée")}
            />
          </Field>

          {canBoot && (
            <Collapsible open={bootOpen} onOpenChange={setBootOpen} className="rounded-lg border">
              <CollapsibleTrigger asChild>
                <button type="button" className="flex w-full items-center gap-2 px-3 py-2 text-left text-sm font-medium">
                  <ChevronRight className={cn("size-4 transition-transform", bootOpen && "rotate-90")} />
                  {t("Démarrage réseau et options (facultatif)")}
                </button>
              </CollapsibleTrigger>
              <CollapsibleContent className="space-y-4 px-3 pb-3">
                <p className="text-xs text-muted-foreground">
                  {t(
                    "Pour cet appareil seulement : remplace les réglages de l'étendue et de sa classe (ex. : un autre fichier de démarrage).",
                  )}
                </p>
                <BootFields
                  idPrefix="rs-boot"
                  nextServer={form.nextServer}
                  bootFile={form.bootFile}
                  onChange={(patch) => set(patch)}
                  err={err}
                  serverHelp={t("Vide : celui de l'étendue ou de la classe.")}
                />
                <OptionRowsEditor rows={form.options} onChange={(options) => set({ options })} err={err} prefix="options" />
              </CollapsibleContent>
            </Collapsible>
          )}

          <FormError message={formError(save.error, known)} />
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => requestOpenChange(false)}>
              {t("Annuler")}
            </Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {reservation ? t("Enregistrer") : t("Réserver")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
