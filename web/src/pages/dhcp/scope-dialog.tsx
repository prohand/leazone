import * as React from "react"
import { Link } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Info, Loader2, Plus, Sparkles, TriangleAlert, X } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { dhcpStatusQuery, interfacesQuery, qk, reservationsQuery, vlansQuery } from "@/api/queries"
import type { NetInterface, Scope, ScopeInput, ScopeMode } from "@/api/types"
import { ListInput, ModeBadge, SwitchRow } from "@/components/dhcp"
import { Field, FormError } from "@/components/form-field"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { useDiscardGuard } from "@/components/unsaved-changes"
import {
  fmtInt,
  ipToInt,
  MAX_LEASE_SECONDS,
  MAX_SCOPE_SIZE,
  MIN_LEASE_SECONDS,
  modeHelp,
  ownDdnsDomain,
  net4String,
  netContains,
  netHostContains,
  parseNet4,
  reverseZonesOf,
  reverseZonesSummary,
  SCOPE_MAX_PREFIX,
  SCOPE_MIN_PREFIX,
  suggestRange,
  vlanLabel,
  type Net4,
} from "@/lib/dhcp"
import { fieldError, formError } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { isDomainName, isIPv4 } from "@/lib/net"
import {
  BootFields,
  checkBoot,
  checkClasses,
  checkOptionRows,
  ClassesEditor,
  cleanClassRows,
  cleanOptionRows,
  OptionRowsEditor,
  toClasses,
  toClassRows,
  toOptionRows,
  toOptions,
  type ClassRow,
  type OptionRow,
} from "./dhcp-boot"

type Unit = "s" | "min" | "h" | "j"
const unitSeconds: Record<Unit, number> = { s: 1, min: 60, h: 3600, j: 86400 }

type Form = {
  name: string
  vlanId: string
  enabled: boolean
  network: string
  rangeStart: string
  rangeEnd: string
  exclusions: { start: string; end: string }[]
  gateway: string
  dnsServers: string[]
  domain: string
  ntpServers: string[]
  leaseValue: string
  leaseUnit: Unit
  options: OptionRow[]
  nextServer: string
  bootFile: string
  classes: ClassRow[]
  knownOnly: boolean
  direct: boolean
  interface: string
  relay: boolean
  relayAgents: string[]
  ddnsEnabled: boolean
  ddnsDomain: string
  pingCheck: boolean
  alertThreshold: string
}

const emptyForm = (): Form => ({
  name: "",
  vlanId: "",
  enabled: true,
  network: "",
  rangeStart: "",
  rangeEnd: "",
  exclusions: [],
  gateway: "",
  dnsServers: [],
  domain: "",
  ntpServers: [],
  leaseValue: "1",
  leaseUnit: "j",
  options: [],
  nextServer: "",
  bootFile: "",
  classes: [],
  knownOnly: false,
  direct: true,
  interface: "",
  relay: false,
  relayAgents: [],
  // Off until a domain is typed (see setDomain): DDNS without a domain is refused by the server.
  ddnsEnabled: false,
  ddnsDomain: "",
  pingCheck: false,
  alertThreshold: "80",
})

function splitLease(seconds?: number): { leaseValue: string; leaseUnit: Unit } {
  const s = seconds && seconds > 0 ? seconds : 86400
  if (s % 86400 === 0) return { leaseValue: String(s / 86400), leaseUnit: "j" }
  if (s % 3600 === 0) return { leaseValue: String(s / 3600), leaseUnit: "h" }
  if (s % 60 === 0) return { leaseValue: String(s / 60), leaseUnit: "min" }
  // Exact value (90 s typed as "1,5 min"): rounding to minutes would change the lease on save.
  return { leaseValue: String(s), leaseUnit: "s" }
}

/** Lease in seconds as typed; the scope's own value when the field was not changed. */
function leaseTimeOf(f: Form, scope: Scope | null): number {
  const orig = scope?.leaseTime
  if (orig && orig > 0) {
    const shown = splitLease(orig)
    if (f.leaseValue.trim() === shown.leaseValue && f.leaseUnit === shown.leaseUnit) return orig
  }
  return Math.round(Number(f.leaseValue.replace(",", ".")) * unitSeconds[f.leaseUnit])
}

export function toForm(s: Scope): Form {
  return {
    name: s.name ?? "",
    vlanId: s.vlanId != null ? String(s.vlanId) : "",
    enabled: s.enabled !== false,
    network: s.network ?? "",
    rangeStart: s.rangeStart ?? "",
    rangeEnd: s.rangeEnd ?? "",
    exclusions: (s.exclusions ?? []).map((r) => ({ start: r.start, end: r.end })),
    gateway: s.gateway ?? "",
    dnsServers: s.dnsServers ?? [],
    domain: s.domain ?? "",
    ntpServers: s.ntpServers ?? [],
    ...splitLease(s.leaseTime),
    options: toOptionRows(s.options),
    nextServer: s.nextServer ?? "",
    bootFile: s.bootFile ?? "",
    classes: toClassRows(s.classes),
    knownOnly: !!s.knownClientsOnly,
    direct: !!s.interface,
    interface: s.interface ?? "",
    relay: !!s.relay,
    relayAgents: s.relayAgents ?? [],
    ddnsEnabled: s.ddnsEnabled !== false,
    ddnsDomain: ownDdnsDomain(s),
    pingCheck: !!s.pingCheck,
    alertThreshold: String(s.alertThreshold ?? 80),
  }
}

/** Drop empty list rows before validation, so error indexes match what is sent. */
function clean(f: Form): Form {
  const trimmed = (l: string[]) => l.map((x) => x.trim()).filter(Boolean)
  return {
    ...f,
    exclusions: f.exclusions
      .map((r) => ({ start: r.start.trim(), end: r.end.trim() }))
      .filter((r) => r.start || r.end)
      .map((r) => ({ start: r.start, end: r.end || r.start })),
    dnsServers: trimmed(f.dnsServers),
    ntpServers: trimmed(f.ntpServers),
    relayAgents: trimmed(f.relayAgents),
    options: cleanOptionRows(f.options),
    classes: cleanClassRows(f.classes),
  }
}

export function toInput(f: Form, scope: Scope | null): ScopeInput {
  return {
    name: f.name.trim(),
    vlanId: f.vlanId.trim() ? Number(f.vlanId) : null,
    enabled: f.enabled,
    network: f.network.trim(),
    rangeStart: f.rangeStart.trim(),
    rangeEnd: f.rangeEnd.trim(),
    exclusions: f.exclusions,
    leaseTime: leaseTimeOf(f, scope),
    gateway: f.gateway.trim(),
    dnsServers: f.dnsServers,
    domain: f.domain.trim().replace(/\.$/, ""),
    ntpServers: f.ntpServers,
    options: toOptions(f.options),
    nextServer: f.nextServer.trim(),
    bootFile: f.bootFile.trim(),
    classes: toClasses(f.classes),
    knownClientsOnly: f.knownOnly,
    interface: f.direct && f.interface ? f.interface : null,
    relay: f.relay,
    // Hidden without the relay: those saved stay, for when it comes back.
    relayAgents: f.relay ? f.relayAgents : (scope?.relayAgents ?? []),
    ddnsEnabled: f.ddnsEnabled,
    ddnsDomain: f.ddnsDomain.trim().replace(/\.$/, ""),
    pingCheck: f.pingCheck,
    alertThreshold: Number(f.alertThreshold),
  }
}

/** Gateway inside the distributed range and not excluded (the server refuses it). */
function gatewayInRange(f: Form): boolean {
  const g = ipToInt(f.gateway.trim())
  const a = ipToInt(f.rangeStart.trim())
  const b = ipToInt(f.rangeEnd.trim())
  if (g === null || a === null || b === null || g < a || g > b) return false
  return !f.exclusions.some((r) => {
    const x = ipToInt(r.start.trim())
    const y = ipToInt((r.end || r.start).trim())
    return x !== null && y !== null && g >= x && g <= y
  })
}

/** Client-side mirror of dhcpconf.validate (scopes.go): same rules, so the server rarely answers 422. */
export function validate(f: Form, otherVlan = false): Record<string, string> {
  const e: Record<string, string> = {}
  const parsed = parseNet4(f.network)
  const prefixOk = !!parsed && parsed.prefix >= SCOPE_MIN_PREFIX && parsed.prefix <= SCOPE_MAX_PREFIX
  const net = prefixOk ? parsed : null
  const host = (ip: string) => netHostContains(net, ip)
  const name = f.name.trim()
  if (!name) e.name = t("Obligatoire.")
  else if (name.length > 64) e.name = t("64 caractères au plus.")
  // "Another number" left empty: it would be saved without any VLAN.
  if (f.vlanId.trim() || otherVlan) {
    const v = Number(f.vlanId)
    if (!/^\d+$/.test(f.vlanId.trim()) || v < 1 || v > 4094) e.vlanId = t("Numéro entre 1 et 4094.")
  }
  if (!f.network.trim()) e.network = t("Obligatoire.")
  else if (!parsed) e.network = t("Réseau IPv4 non valide (ex. : 192.168.20.0/24).")
  else if (!prefixOk) e.network = t("Préfixe entre /{min} et /{max}.", { min: SCOPE_MIN_PREFIX, max: SCOPE_MAX_PREFIX })
  for (const k of ["rangeStart", "rangeEnd"] as const) {
    const v = f[k].trim()
    if (!v) e[k] = t("Obligatoire.")
    else if (!isIPv4(v)) e[k] = t("Adresse IPv4 non valide.")
    else if (net && !host(v))
      e[k] = netContains(net, v)
        ? t("Ni l'adresse du réseau, ni celle de broadcast.")
        : t("Hors du réseau {n}.", { n: net4String(net) })
  }
  const start = ipToInt(f.rangeStart.trim())
  const end = ipToInt(f.rangeEnd.trim())
  if (!e.rangeStart && !e.rangeEnd && start !== null && end !== null) {
    if (start > end) e.rangeEnd = t("La fin doit être après le début.")
    else if (end - start + 1 > MAX_SCOPE_SIZE) e.rangeEnd = t("Plage trop grande ({n} adresses au plus).", { n: fmtInt.format(MAX_SCOPE_SIZE) })
  }
  const rangeOk = !e.rangeStart && !e.rangeEnd && start !== null && end !== null
  f.exclusions.forEach((r, i) => {
    const a = ipToInt(r.start)
    const b = ipToInt(r.end)
    if (a === null || b === null) e[`exclusions[${i}]`] = t("Adresses IPv4 attendues.")
    else if (a > b) e[`exclusions[${i}]`] = t("La fin doit être après le début.")
    else if (rangeOk && (a < start || b > end)) e[`exclusions[${i}]`] = t("L'exclusion doit être dans la plage.")
  })
  const lease = Number(f.leaseValue.replace(",", "."))
  const leaseSeconds = lease * unitSeconds[f.leaseUnit]
  if (!(lease > 0)) e.leaseTime = t("Durée positive.")
  else if (leaseSeconds < MIN_LEASE_SECONDS) e.leaseTime = t("Au moins 1 minute.")
  else if (leaseSeconds > MAX_LEASE_SECONDS) e.leaseTime = t("365 jours au plus.")
  const gw = f.gateway.trim()
  if (gw) {
    if (!isIPv4(gw)) e.gateway = t("Adresse IPv4 non valide.")
    else if (net && !host(gw))
      e.gateway = netContains(net, gw)
        ? t("La passerelle ne peut pas être l'adresse du réseau ni celle de broadcast.")
        : t("La passerelle doit être dans le réseau.")
    else if (gatewayInRange(f)) e.gateway = t("La passerelle est dans la plage distribuée : ajoutez une exclusion.")
  }
  f.dnsServers.forEach((v, i) => !isIPv4(v) && (e[`dnsServers[${i}]`] = t("Adresse IPv4 non valide.")))
  f.ntpServers.forEach((v, i) => !isIPv4(v) && (e[`ntpServers[${i}]`] = t("Adresse IPv4 non valide.")))
  if (f.relay) f.relayAgents.forEach((v, i) => !isIPv4(v) && (e[`relayAgents[${i}]`] = t("Adresse IPv4 non valide.")))
  if (f.domain.trim() && !isDomainName(f.domain.trim())) e.domain = t("Nom de domaine non valide.")
  checkOptionRows("options", f.options, e)
  checkBoot("", f.nextServer, f.bootFile, e)
  checkClasses(f.classes, e)
  if (f.direct && !f.interface) e.interface = t("Choisissez l'interface du VLAN, ou désactivez le mode direct.")
  // Server rule: the DDNS domain defaults to the scope domain; one of them is required when DDNS is on.
  if (f.ddnsEnabled) {
    const d = f.ddnsDomain.trim()
    if (d && !isDomainName(d)) e.ddnsDomain = t("Nom de domaine non valide (ex. : invites.lan).")
    else if (!d && !f.domain.trim())
      e.ddnsDomain = t("Indiquez le domaine DNS (ou le domaine de l'étendue), ou désactivez l'enregistrement dans le DNS.")
  }
  const threshold = Number(f.alertThreshold)
  if (!/^\d+$/.test(f.alertThreshold.trim()) || threshold < 1 || threshold > 100) e.alertThreshold = t("Entre 1 et 100.")
  return e
}

// Field keys the form shows next to a control (others go on the form-level line).
const shownKey = (k: string) =>
  /^(name|vlanId|enabled|network|rangeStart|rangeEnd|leaseTime|gateway|domain|interface|relay|ddnsEnabled|ddnsDomain|pingCheck|alertThreshold|options|exclusions|dnsServers|ntpServers|relayAgents|nextServer|bootFile|classes|knownClientsOnly)$/.test(
    k,
  ) || /^(exclusions|dnsServers|ntpServers|relayAgents|options|classes)\[\d+\]/.test(k)

/** IPv4 addresses of an interface that fall inside `net`. */
function addressesIn(i: NetInterface, net: Net4 | null) {
  return (i.addresses ?? []).filter((a) => a.family !== "ipv6" && netContains(net, a.address ?? ""))
}

function Section({ title, description, children }: { title: string; description?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section className="space-y-4 border-t pt-5 first:border-t-0 first:pt-0">
      <div className="space-y-0.5">
        <h3 className="text-sm font-semibold">{title}</h3>
        {description && <p className="text-xs text-muted-foreground">{description}</p>}
      </div>
      {children}
    </section>
  )
}

export function ScopeDialog({
  open,
  onOpenChange,
  scope,
  defaultVlanId,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  /** null = new scope */
  scope: Scope | null
  defaultVlanId?: number
}) {
  const qc = useQueryClient()
  const ifaces = useQuery({ ...interfacesQuery, enabled: open, refetchInterval: open ? 10_000 : false })
  const vlans = useQuery({ ...vlansQuery, enabled: open, refetchInterval: false })
  const status = useQuery({ ...dhcpStatusQuery, enabled: open })
  const [form, setForm] = React.useState<Form>(emptyForm)
  // "Known clients only" without any reservation would serve nobody: say so.
  const reservations = useQuery({ ...reservationsQuery(scope?.id), enabled: open && !!scope?.id })
  const [local, setLocal] = React.useState<Record<string, string>>({})
  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: form })
  const [vlanChoice, setVlanChoice] = React.useState("none")
  // The range follows the network until the user types one.
  const [rangeTouched, setRangeTouched] = React.useState(false)
  // On a new scope, DNS registration follows the domain until the user flips the switch.
  const [ddnsTouched, setDdnsTouched] = React.useState(false)
  const bodyRef = React.useRef<HTMLDivElement>(null)

  const save = useMutation({
    mutationFn: (body: ScopeInput) =>
      scope?.id ? api.put("/dhcp/scopes/{id}", { params: { id: scope.id }, body }) : api.post("/dhcp/scopes", { body }),
    meta: { silent: true },
    onSuccess: (s) => {
      void qc.invalidateQueries({ queryKey: qk.dhcp })
      void qc.invalidateQueries({ queryKey: qk.vlans })
      void qc.invalidateQueries({ queryKey: qk.zones })
      toast.success(scope ? t("Étendue modifiée.") : t("Étendue « {name} » créée.", { name: s.name ?? "" }), {
        description:
          !scope && (s.reverseZones ?? []).length > 0
            ? (s.reverseZones ?? []).length > 1
              ? t("Zones inverses : {z}", { z: reverseZonesSummary(s.reverseZones ?? []) })
              : t("Zone inverse : {z}", { z: reverseZonesSummary(s.reverseZones ?? []) })
            : undefined,
      })
      onOpenChange(false)
    },
  })

  const knownVlans = React.useMemo(
    () =>
      (vlans.data?.items ?? [])
        .map((v) => ({ id: v.vlanId ?? 0, name: v.name ?? "" }))
        .filter((v) => v.id > 0)
        .sort((a, b) => a.id - b.id),
    [vlans.data],
  )

  React.useEffect(() => {
    if (!open) return
    const f = scope ? toForm(scope) : emptyForm()
    setForm(f)
    setLocal({})
    setRangeTouched(!!scope)
    setDdnsTouched(!!scope)
    setVlanChoice(f.vlanId ? f.vlanId : "none")
    save.reset()
    // Reset only when the dialog opens.
  }, [open])

  // Pre-select a VLAN given by the caller (e.g. "Créer une étendue" on a VLAN card), once data is there.
  const appliedDefault = React.useRef(false)
  React.useEffect(() => {
    if (!open) {
      appliedDefault.current = false
      return
    }
    if (scope || !defaultVlanId || appliedDefault.current || !ifaces.data || !vlans.data) return
    appliedDefault.current = true
    pickVlan(String(defaultVlanId))
  }, [open, scope, defaultVlanId, ifaces.data, vlans.data])

  // After a failed submit, bring the first field error into view.
  const scrollToError = () =>
    requestAnimationFrame(() => {
      const el = bodyRef.current?.querySelector('[data-slot="field-error"]')
      el?.scrollIntoView({ block: "center", behavior: "smooth" })
    })
  React.useEffect(() => {
    if (save.isError) scrollToError()
  }, [save.error])

  // Editing a field hides its client-side error (and those of its list items).
  const clearLocal = (keys: string[]) =>
    setLocal((l) => {
      const next = Object.fromEntries(
        Object.entries(l).filter(([k]) => !keys.some((p) => k === p || k.startsWith(`${p}[`) || k.startsWith(`${p}.`))),
      )
      return Object.keys(next).length === Object.keys(l).length ? l : next
    })
  const set = (patch: Partial<Form>) => {
    setForm((f) => ({ ...f, ...patch }))
    clearLocal(Object.keys(patch).map((k) => (k === "leaseValue" || k === "leaseUnit" ? "leaseTime" : k)))
    // The server names the items of a list by their place, which changes with the list.
    if (save.isError && Object.values(patch).some(Array.isArray)) save.reset()
  }
  const err = (k: string) => local[k] ?? fieldError(save.error, k)
  const errItem = (prefix: string, i: number) =>
    err(`${prefix}[${i}]`) ?? err(`${prefix}[${i}].start`) ?? err(`${prefix}[${i}].end`)

  const net = parseNet4(form.network)
  const hostIfaces = React.useMemo(
    () => (ifaces.data?.items ?? []).filter((i) => i.type !== "loopback" && i.present !== false),
    [ifaces.data],
  )
  const sortedIfaces = React.useMemo(
    () =>
      [...hostIfaces].sort((a, b) => {
        const d = addressesIn(b, net).length - addressesIn(a, net).length
        return d !== 0 ? d : (a.name ?? "").localeCompare(b.name ?? "")
      }),
    [hostIfaces, form.network],
  )
  const chosenIface = hostIfaces.find((i) => i.name === form.interface)
  const chosenInNet = chosenIface ? addressesIn(chosenIface, net) : []

  /** Network (and range) from an interface address, when the form has none yet. */
  const fillFromIface = (f: Form, i: NetInterface | undefined): Form => {
    if (!i || f.network.trim()) return f
    const a = (i.addresses ?? []).find((x) => x.family !== "ipv6" && x.network)
    if (!a?.network) return f
    const r = !rangeTouched ? suggestRange(a.network) : null
    return { ...f, network: a.network, ...(r ? { rangeStart: r.start, rangeEnd: r.end } : {}) }
  }

  const pickVlan = (choice: string) => {
    setVlanChoice(choice)
    if (choice === "none" || choice === "other") {
      set({ vlanId: "" })
      return
    }
    const id = Number(choice)
    clearLocal(["vlanId", "name", "interface", "network", "rangeStart", "rangeEnd"])
    setForm((f) => {
      let next: Form = { ...f, vlanId: choice }
      const label = knownVlans.find((v) => v.id === id)?.name
      if (!f.name.trim() && label) next.name = `${id} - ${label}`
      // Suggest the host interface of this VLAN for direct mode.
      const iface = hostIfaces.find((i) => i.vlanId === id)
      if (iface && f.direct && !f.interface) next.interface = iface.name ?? ""
      next = fillFromIface(next, iface)
      return next
    })
  }

  const setNetwork = (v: string) => {
    clearLocal(["network", "rangeStart", "rangeEnd"])
    setForm((f) => {
      const r = !rangeTouched ? suggestRange(v) : null
      return { ...f, network: v, ...(r ? { rangeStart: r.start, rangeEnd: r.end } : {}) }
    })
  }

  const setDomain = (v: string) => {
    if (ddnsTouched) set({ domain: v })
    else set({ domain: v, ddnsEnabled: !!v.trim() })
  }

  const pickIface = (name: string) => {
    const iface = hostIfaces.find((i) => i.name === name)
    let next: Form = { ...form, interface: name }
    if (!form.vlanId && iface?.vlanId) {
      next.vlanId = String(iface.vlanId)
      setVlanChoice(knownVlans.some((v) => v.id === iface.vlanId) ? String(iface.vlanId) : "other")
    }
    next = fillFromIface(next, iface)
    clearLocal(["interface", "vlanId", "network", "rangeStart", "rangeEnd"])
    setForm(next)
  }

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const f = clean(form)
    setForm(f)
    const errors = validate(f, vlanChoice === "other")
    setLocal(errors)
    save.reset()
    if (Object.keys(errors).length > 0) {
      scrollToError()
      return
    }
    save.mutate(toInput(f, scope))
  }

  const mode: ScopeMode = form.direct && form.interface ? (form.relay ? "both" : "direct") : form.relay ? "relay" : "none"
  const suggestion = suggestRange(form.network)
  const prefixOk = !!net && net.prefix >= SCOPE_MIN_PREFIX && net.prefix <= SCOPE_MAX_PREFIX
  const savedZones = scope && form.network === scope.network ? (scope.reverseZones ?? []) : []
  const reverseZones = savedZones.length > 0 ? savedZones : prefixOk ? reverseZonesOf(form.network) : []
  const gwInRange = !!net && isIPv4(form.gateway.trim()) && netHostContains(net, form.gateway.trim()) && gatewayInRange(form)
  const pingUnavailable = status.data?.pingAvailable === false
  const hasLocalErrors = Object.keys(local).length > 0
  const placeholderIp = (last: number) => (net ? `${form.network.split(".").slice(0, 3).join(".")}.${last}` : `192.168.20.${last}`)

  return (
    <Dialog open={open} onOpenChange={requestOpenChange}>
      <DialogContent className="flex max-h-[92svh] flex-col gap-0 p-0 sm:max-w-3xl">
        <form onSubmit={submit} className="flex min-h-0 flex-1 flex-col" noValidate>
          <DialogHeader className="border-b px-6 pt-6 pb-4">
            <DialogTitle>{scope ? t("Modifier « {name} »", { name: scope.name ?? "" }) : t("Nouvelle étendue")}</DialogTitle>
            <DialogDescription>
              {t("Plage d'adresses que Leazone distribue sur un réseau, avec les réglages envoyés aux clients.")}
            </DialogDescription>
          </DialogHeader>

          <div ref={bodyRef} className="min-h-0 flex-1 space-y-6 overflow-y-auto px-6 py-5">
            {/* ---- Général ---- */}
            <Section title={t("Général")}>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label={t("Nom")} htmlFor="sc-name" error={err("name")}>
                  <Input id="sc-name" value={form.name} onChange={(e) => set({ name: e.target.value })} placeholder={t("20 - Invités")} />
                </Field>
                <Field
                  label="VLAN"
                  htmlFor="sc-vlan"
                  error={err("vlanId")}
                  help={vlanChoice === "other" ? t("Un nom de VLAN est créé s'il n'existe pas.") : undefined}
                >
                  <div className="flex gap-2">
                    <Select value={vlanChoice} onValueChange={pickVlan}>
                      <SelectTrigger id="sc-vlan" className="w-full min-w-0 flex-1" aria-label="VLAN">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="none">{t("Aucun VLAN")}</SelectItem>
                        {knownVlans.map((v) => (
                          <SelectItem key={v.id} value={String(v.id)}>
                            {vlanLabel(v.id, v.name)}
                          </SelectItem>
                        ))}
                        <SelectItem value="other">{t("Autre numéro…")}</SelectItem>
                      </SelectContent>
                    </Select>
                    {vlanChoice === "other" && (
                      <Input
                        aria-label={t("Numéro de VLAN")}
                        inputMode="numeric"
                        className="w-24"
                        autoFocus
                        value={form.vlanId}
                        onChange={(e) => set({ vlanId: e.target.value })}
                        placeholder="1-4094"
                      />
                    )}
                  </div>
                </Field>
              </div>
              <SwitchRow id="sc-enabled" title={t("Étendue activée")} description={t("Désactivée : Leazone ne répond plus aux clients de ce réseau.")}>
                <Switch id="sc-enabled" checked={form.enabled} onCheckedChange={(v) => set({ enabled: v })} />
              </SwitchRow>
            </Section>

            {/* ---- Réseau ---- */}
            <Section title={t("Réseau")} description={t("Adresses que les clients peuvent recevoir.")}>
              <Field
                label={t("Réseau")}
                htmlFor="sc-network"
                error={err("network")}
                help={
                  net && prefixOk
                    ? t("{n} adresses utilisables.", { n: fmtInt.format(net.size - 2) })
                    : net
                      ? t("Préfixe entre /{min} et /{max}.", { min: SCOPE_MIN_PREFIX, max: SCOPE_MAX_PREFIX })
                      : t("Ex. : 192.168.20.0/24")
                }
              >
                <Input
                  id="sc-network"
                  className="font-mono sm:max-w-64"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={form.network}
                  onChange={(e) => setNetwork(e.target.value)}
                  onBlur={() => net && form.network !== net4String(net) && set({ network: net4String(net) })}
                  placeholder="192.168.20.0/24"
                />
              </Field>
              <div className="space-y-2">
                <div className="grid gap-4 sm:grid-cols-2">
                  <Field label={t("Début de plage")} htmlFor="sc-start" error={err("rangeStart")}>
                    <Input
                      id="sc-start"
                      className="font-mono"
                      value={form.rangeStart}
                      onChange={(e) => {
                        setRangeTouched(true)
                        set({ rangeStart: e.target.value })
                      }}
                      placeholder={placeholderIp(100)}
                    />
                  </Field>
                  <Field label={t("Fin de plage")} htmlFor="sc-end" error={err("rangeEnd")}>
                    <Input
                      id="sc-end"
                      className="font-mono"
                      value={form.rangeEnd}
                      onChange={(e) => {
                        setRangeTouched(true)
                        set({ rangeEnd: e.target.value })
                      }}
                      placeholder={placeholderIp(199)}
                    />
                  </Field>
                </div>
                {suggestion && (form.rangeStart !== suggestion.start || form.rangeEnd !== suggestion.end) && (
                  <Button
                    type="button"
                    variant="link"
                    size="sm"
                    className="h-auto px-0 text-xs"
                    onClick={() => set({ rangeStart: suggestion.start, rangeEnd: suggestion.end })}
                  >
                    <Sparkles /> {t("Proposer {a} – {b}", { a: suggestion.start, b: suggestion.end })}
                  </Button>
                )}
              </div>
              <div className="space-y-2">
                <p className="text-sm font-medium">{t("Exclusions")}</p>
                <p className="text-xs text-muted-foreground">{t("Adresses de la plage à ne jamais donner (ex. : imprimantes en IP fixe).")}</p>
                {form.exclusions.map((r, i) => {
                  const e = errItem("exclusions", i)
                  return (
                    <div key={i} className="space-y-1">
                      <div className="flex items-center gap-2">
                        <Input
                          aria-label={t("Exclusion {n} : début", { n: i + 1 })}
                          className="font-mono"
                          value={r.start}
                          aria-invalid={!!e || undefined}
                          onChange={(ev) =>
                            set({ exclusions: form.exclusions.map((x, j) => (j === i ? { ...x, start: ev.target.value } : x)) })
                          }
                          placeholder={placeholderIp(150)}
                        />
                        <span className="text-muted-foreground">–</span>
                        <Input
                          aria-label={t("Exclusion {n} : fin", { n: i + 1 })}
                          className="font-mono"
                          value={r.end}
                          aria-invalid={!!e || undefined}
                          onChange={(ev) =>
                            set({ exclusions: form.exclusions.map((x, j) => (j === i ? { ...x, end: ev.target.value } : x)) })
                          }
                          placeholder={placeholderIp(159)}
                        />
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-sm"
                          aria-label={t("Retirer l'exclusion")}
                          className="text-muted-foreground hover:text-destructive"
                          onClick={() => set({ exclusions: form.exclusions.filter((_, j) => j !== i) })}
                        >
                          <X />
                        </Button>
                      </div>
                      {e && (
                        <p data-slot="field-error" className="text-sm text-destructive">
                          {e}
                        </p>
                      )}
                    </div>
                  )
                })}
                {err("exclusions") && (
                  <p data-slot="field-error" className="text-sm text-destructive">
                    {err("exclusions")}
                  </p>
                )}
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => set({ exclusions: [...form.exclusions, { start: "", end: "" }] })}
                >
                  <Plus /> {t("Ajouter une exclusion")}
                </Button>
              </div>
            </Section>

            {/* ---- Options ---- */}
            <Section title={t("Options")} description={t("Réglages envoyés aux clients avec leur adresse.")}>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label={t("Passerelle")} htmlFor="sc-gateway" error={err("gateway")} help={t("Le routeur du réseau.")}>
                  <Input
                    id="sc-gateway"
                    className="font-mono"
                    value={form.gateway}
                    onChange={(e) => set({ gateway: e.target.value })}
                    placeholder={placeholderIp(1)}
                  />
                  {gwInRange && (
                    <p className="flex flex-wrap items-center gap-x-1.5 text-xs text-warning">
                      {!err("gateway") && (
                        <>
                          <TriangleAlert className="size-3.5 shrink-0" />
                          <span>{t("Dans la plage distribuée : à exclure.")}</span>
                        </>
                      )}
                      <Button
                        type="button"
                        variant="link"
                        size="sm"
                        className="h-auto px-0 text-xs"
                        onClick={() => {
                          const g = form.gateway.trim()
                          set({ exclusions: [...form.exclusions, { start: g, end: g }], gateway: g })
                        }}
                      >
                        {t("Exclure {ip}", { ip: form.gateway.trim() })}
                      </Button>
                    </p>
                  )}
                </Field>
                <Field label={t("Durée du bail")} htmlFor="sc-lease" error={err("leaseTime")} help={t("Les clients renouvellent à mi-parcours.")}>
                  <div className="flex gap-2">
                    <Input
                      id="sc-lease"
                      inputMode="decimal"
                      className="w-24"
                      value={form.leaseValue}
                      onChange={(e) => set({ leaseValue: e.target.value })}
                    />
                    <Select value={form.leaseUnit} onValueChange={(v) => set({ leaseUnit: v as Unit })}>
                      <SelectTrigger className="w-32" aria-label={t("Unité de la durée")}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="s">{t("secondes")}</SelectItem>
                        <SelectItem value="min">{t("minutes")}</SelectItem>
                        <SelectItem value="h">{t("heures")}</SelectItem>
                        <SelectItem value="j">{t("jours")}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </Field>
              </div>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field
                  label={t("Serveurs DNS")}
                  htmlFor={form.dnsServers.length > 0 ? "sc-dns" : undefined}
                  error={err("dnsServers")}
                  help={t("En général l'adresse de Leazone sur ce réseau.")}
                >
                  <ListInput
                    id="sc-dns"
                    label={t("Serveurs DNS")}
                    values={form.dnsServers}
                    onChange={(v) => set({ dnsServers: v })}
                    placeholder={chosenInNet[0]?.address ?? placeholderIp(1)}
                    addLabel={t("Ajouter un serveur DNS")}
                    errorAt={(i) => err(`dnsServers[${i}]`)}
                  />
                </Field>
                <Field
                  label={t("Serveurs NTP")}
                  htmlFor={form.ntpServers.length > 0 ? "sc-ntp" : undefined}
                  error={err("ntpServers")}
                  help={t("Facultatif : serveurs d'heure.")}
                >
                  <ListInput
                    id="sc-ntp"
                    label={t("Serveurs NTP")}
                    values={form.ntpServers}
                    onChange={(v) => set({ ntpServers: v })}
                    placeholder={placeholderIp(1)}
                    addLabel={t("Ajouter un serveur NTP")}
                    errorAt={(i) => err(`ntpServers[${i}]`)}
                  />
                </Field>
              </div>
              <Field label={t("Domaine")} htmlFor="sc-domain" error={err("domain")} help={t("Suffixe donné aux clients (option 15).")}>
                <Input
                  id="sc-domain"
                  className="sm:max-w-64"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={form.domain}
                  onChange={(e) => setDomain(e.target.value)}
                  placeholder={t("invites.lan")}
                />
              </Field>
              <CustomOptions form={form} set={set} err={err} />
            </Section>

            {/* ---- Démarrage réseau ---- */}
            <Section
              title={t("Démarrage réseau (PXE)")}
              description={t("Pour les postes qui démarrent sur le réseau. Les classes donnent un fichier différent selon le client (BIOS, UEFI, iPXE…) : la première qui correspond gagne.")}
            >
              <BootFields
                idPrefix="sc-boot"
                nextServer={form.nextServer}
                bootFile={form.bootFile}
                onChange={(patch) => set(patch)}
                err={err}
              />
              <div className="space-y-2">
                <p className="text-sm font-medium">{t("Classes de clients")}</p>
                <p className="text-xs text-muted-foreground">
                  {t(
                    "Une classe reconnaît un client par ce qu'il envoie (options 60, 77, 93 ou début de MAC) et remplace pour lui le serveur, le fichier et les options de l'étendue.",
                  )}
                </p>
                <ClassesEditor
                  rows={form.classes}
                  onChange={(classes) => set({ classes })}
                  err={err}
                  defaultServer={form.nextServer.trim() || chosenInNet[0]?.address}
                />
              </div>
            </Section>

            {/* ---- Mode de service ---- */}
            <Section
              title={t("Mode de service")}
              description={
                <span className="inline-flex flex-wrap items-center gap-2">
                  {t("Mode obtenu :")} <ModeBadge mode={mode} /> <span>{modeHelp[mode]}</span>
                </span>
              }
            >
              <div className="space-y-3 rounded-lg border p-3">
                <div className="flex items-center justify-between gap-3">
                  <label htmlFor="sc-direct" className="flex flex-col gap-0.5 text-sm">
                    <span className="font-medium">{t("Direct")}</span>
                    <span className="text-xs text-muted-foreground">{t("Leazone a une patte dans le VLAN et répond lui-même sur cette interface.")}</span>
                  </label>
                  <Switch id="sc-direct" checked={form.direct} onCheckedChange={(v) => set({ direct: v })} />
                </div>
                {form.direct && (
                  <Field label={t("Interface")} htmlFor="sc-iface" error={err("interface")}>
                    <Select value={form.interface || "__none"} onValueChange={(v) => pickIface(v === "__none" ? "" : v)}>
                      <SelectTrigger id="sc-iface" className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="__none">{t("Choisir une interface…")}</SelectItem>
                        {form.interface && !chosenIface && (
                          <SelectItem value={form.interface}>{t("{name} (absente de l'hôte)", { name: form.interface })}</SelectItem>
                        )}
                        {sortedIfaces.map((i) => {
                          const inNet = addressesIn(i, net)
                          const v4 = (i.addresses ?? []).filter((a) => a.family !== "ipv6")
                          return (
                            <SelectItem key={i.name} value={i.name ?? ""}>
                              <span className="font-medium">{i.name}</span>
                              <span className="font-mono text-xs text-muted-foreground">
                                {v4.length ? v4.map((a) => `${a.address}/${a.prefixLength}`).join(", ") : t("aucune IPv4")}
                              </span>
                              {inNet.length > 0 && <span className="text-xs text-success">{t("dans le réseau")}</span>}
                            </SelectItem>
                          )
                        })}
                      </SelectContent>
                    </Select>
                    {chosenIface && net && chosenInNet.length === 0 && (
                      <p className="flex items-start gap-1.5 text-xs text-warning">
                        <TriangleAlert className="mt-px size-3.5 shrink-0" />
                        <span>
                          {t(
                            "{name} n'a pas d'adresse dans {net} : donnez-lui une IP de ce réseau sur l'hôte, sinon les clients ne recevront rien.",
                            { name: chosenIface.name ?? "", net: net4String(net) },
                          )}
                        </span>
                      </p>
                    )}
                    {chosenIface && chosenIface.dhcpEnabled === false && (
                      <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
                        <Info className="mt-px size-3.5 shrink-0" />
                        <span>
                          {t("Le DHCP est désactivé sur {name}. Activez-le dans", { name: chosenIface.name ?? "" })}{" "}
                          {/* New tab: what was typed here is kept. */}
                          <Link to="/interfaces" target="_blank" className="underline underline-offset-2">
                            {t("Interfaces")}
                          </Link>
                          .
                        </span>
                      </p>
                    )}
                  </Field>
                )}
              </div>
              <div className="space-y-3 rounded-lg border p-3">
                <div className="flex items-center justify-between gap-3">
                  <label htmlFor="sc-relay" className="flex flex-col gap-0.5 text-sm">
                    <span className="font-medium">{t("Relais")}</span>
                    <span className="text-xs text-muted-foreground">
                      {t("Le routeur du VLAN relaie les demandes vers Leazone (ip helper-address).")}
                    </span>
                  </label>
                  <Switch id="sc-relay" checked={form.relay} onCheckedChange={(v) => set({ relay: v })} />
                </div>
                {form.relay && (
                  <Field
                    label={t("Agents relais supplémentaires")}
                    htmlFor={form.relayAgents.length > 0 ? "sc-relays" : undefined}
                    error={err("relayAgents")}
                    help={t("Facultatif : relais de confiance. Ajoutez un relais dont l'adresse (giaddr) est hors du réseau de l'étendue, ou l'adresse depuis laquelle il envoie si Journaux > DHCP le dit refusé. Les options 82.5 et 118 ne sont suivies que pour ces relais.")}
                  >
                    <ListInput
                      id="sc-relays"
                      label={t("Agents relais supplémentaires")}
                      values={form.relayAgents}
                      onChange={(v) => set({ relayAgents: v })}
                      placeholder="10.255.0.2"
                      addLabel={t("Ajouter un agent relais")}
                      errorAt={(i) => err(`relayAgents[${i}]`)}
                    />
                  </Field>
                )}
              </div>
              {mode === "none" && (
                <p className="flex items-center gap-1.5 text-xs text-warning">
                  <TriangleAlert className="size-3.5" /> {t("Sans mode direct ni relais, l'étendue ne sert aucun client.")}
                </p>
              )}
            </Section>

            {/* ---- DNS automatique ---- */}
            <Section title={t("DNS automatique")} description={t("Les clients reçoivent un nom dans le DNS, ex. : pc-marie.invites.lan.")}>
              <SwitchRow id="sc-ddns" title={t("Enregistrer les clients dans le DNS")}>
                <Switch
                  id="sc-ddns"
                  checked={form.ddnsEnabled}
                  onCheckedChange={(v) => {
                    setDdnsTouched(true)
                    set({ ddnsEnabled: v })
                  }}
                />
              </SwitchRow>
              {form.ddnsEnabled && (
                <Field
                  label={t("Domaine DNS")}
                  htmlFor="sc-ddns-domain"
                  error={err("ddnsDomain")}
                  help={form.domain.trim() ? t("Vide : suit le domaine de l'étendue. La zone est créée si besoin.") : t("Obligatoire. La zone est créée si besoin.")}
                >
                  <Input
                    id="sc-ddns-domain"
                    className="sm:max-w-64"
                    autoCapitalize="none"
                    spellCheck={false}
                    value={form.ddnsDomain}
                    onChange={(e) => set({ ddnsDomain: e.target.value })}
                    placeholder={form.domain || t("invites.lan")}
                  />
                </Field>
              )}
              <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
                <Info className="mt-px size-3.5 shrink-0" />
                <span>
                  {reverseZones.length > 1 ? t("Les zones inverses") : t("La zone inverse")}
                  {reverseZones.length > 0 && (
                    <span className="font-mono" title={reverseZones.length > 2 ? reverseZones.join("\n") : undefined}>
                      {" "}
                      {reverseZonesSummary(reverseZones)}
                    </span>
                  )}{" "}
                  {reverseZones.length > 1 ? t("sont créées automatiquement avec l'étendue.") : t("est créée automatiquement avec l'étendue.")}
                </span>
              </p>
            </Section>

            {/* ---- Avancé ---- */}
            <Section title={t("Avancé")}>
              <SwitchRow
                id="sc-known"
                title={t("Clients connus seulement")}
                description={t("Seuls les appareils qui ont une réservation reçoivent une adresse. Les autres sont ignorés (visible dans les journaux DHCP).")}
              >
                <Switch id="sc-known" checked={form.knownOnly} onCheckedChange={(v) => set({ knownOnly: v })} />
              </SwitchRow>
              {form.knownOnly && (!scope || (reservations.data && (reservations.data.items ?? []).length === 0)) && (
                <p className="flex items-start gap-1.5 text-xs text-warning">
                  <TriangleAlert className="mt-px size-3.5 shrink-0" />
                  <span>{t("Aucune réservation dans cette étendue pour l'instant : aucun appareil ne recevra d'adresse.")}</span>
                </p>
              )}
              <SwitchRow
                id="sc-ping"
                title={t("Ping avant attribution")}
                description={t("Vérifie qu'aucun appareil n'utilise déjà l'adresse avant de la donner (300 ms de plus).")}
              >
                <Switch id="sc-ping" checked={form.pingCheck} onCheckedChange={(v) => set({ pingCheck: v })} />
              </SwitchRow>
              {pingUnavailable && (
                <p className="flex items-start gap-1.5 text-xs text-warning">
                  <TriangleAlert className="mt-px size-3.5 shrink-0" />
                  <span>{t("Le ping ne fonctionne pas sur ce serveur : il manque la capacité NET_RAW. Le réglage est gardé mais sans effet.")}</span>
                </p>
              )}
              <Field label={t("Seuil d'alerte")} htmlFor="sc-alert" error={err("alertThreshold")} help={t("La carte du VLAN passe en rouge au-delà de ce remplissage.")}>
                <div className="flex items-center gap-2">
                  <Input
                    id="sc-alert"
                    inputMode="numeric"
                    className="w-20"
                    value={form.alertThreshold}
                    onChange={(e) => set({ alertThreshold: e.target.value })}
                  />
                  <span className="text-sm text-muted-foreground">%</span>
                </div>
              </Field>
            </Section>
          </div>

          <div className="space-y-3 border-t px-6 py-4">
            {hasLocalErrors && <FormError message={t("Corrigez les champs en rouge.")} />}
            <FormError message={formError(save.error, shownKey) ?? (save.error && !hasLocalErrors ? t("Corrigez les champs en rouge.") : undefined)} />
            <DialogFooter>
              <Button type="button" variant="ghost" onClick={() => requestOpenChange(false)}>
                {t("Annuler")}
              </Button>
              <Button type="submit" disabled={save.isPending}>
                {save.isPending && <Loader2 className="animate-spin" />}
                {scope ? t("Enregistrer") : t("Créer l'étendue")}
              </Button>
            </DialogFooter>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function CustomOptions({
  form,
  set,
  err,
}: {
  form: Form
  set: (p: Partial<Form>) => void
  err: (k: string) => string | undefined
}) {
  return (
    <div className="space-y-2">
      <p className="text-sm font-medium">{t("Options personnalisées")}</p>
      <p className="text-xs text-muted-foreground">
        {t(
          "Pour les options non prévues ci-dessus. Ex. : 66 = serveur TFTP (texte), 67 = fichier de démarrage (texte), 150 = TFTP Cisco (IP). Valeurs : listes séparées par des virgules, hexadécimal en octets (01:02:0a).",
        )}
      </p>
      <OptionRowsEditor rows={form.options} onChange={(options) => set({ options })} err={err} prefix="options" />
    </div>
  )
}
