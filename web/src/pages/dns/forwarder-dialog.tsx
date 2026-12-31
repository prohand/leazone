import * as React from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { FlaskConical, Loader2, TriangleAlert } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { Forwarder, ForwarderInput, ForwarderProtocol, ForwarderTest } from "@/api/types"
import { Field, FormError } from "@/components/form-field"
import { useDiscardGuard } from "@/components/unsaved-changes"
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
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { defaultPort, formatLatency, protocolLongLabel } from "@/lib/dns"
import { fieldError, formError } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { dohIP, isServerIP, urlHost } from "@/lib/net"
import { cn } from "@/lib/utils"
import { serverText } from "@/lib/server-text"
import { LocalZoneNotice } from "./local-zone-notice"

type Form = {
  domain: string
  protocol: ForwarderProtocol
  address: string
  port: string
  tlsServerName: string
  tlsVerify: boolean
  dohUrl: string
}

const protocols: ForwarderProtocol[] = ["udp", "tcp", "dot", "doh"]

const presets: { label: string; form: Partial<Form> }[] = [
  { label: "Quad9 DoT", form: { protocol: "dot", address: "9.9.9.9", port: "853", tlsServerName: "dns.quad9.net", tlsVerify: true, dohUrl: "" } },
  { label: "Cloudflare DoH", form: { protocol: "doh", dohUrl: "https://cloudflare-dns.com/dns-query", address: "1.1.1.1", port: "", tlsServerName: "", tlsVerify: true } },
  { label: "Google DoT", form: { protocol: "dot", address: "8.8.8.8", port: "853", tlsServerName: "dns.google", tlsVerify: true, dohUrl: "" } },
]

const emptyForm = (domain = ""): Form => ({
  domain,
  protocol: "udp",
  address: "",
  port: "53",
  tlsServerName: "",
  tlsVerify: true,
  dohUrl: "",
})

/** Port of the URL, when nothing else is typed. */
function dohPort(url: string): string {
  return /^https:\/\/(?:\[[^\]/]*\]|[^/:]*):(\d+)(?:[/?#]|$)/i.exec(url.trim())?.[1] ?? "443"
}

/** The name is the one the server takes from the URL by itself: not a value to keep when the URL changes. */
function isURLName(name: string, url: string): boolean {
  return urlHost(`https://${name.includes(":") ? `[${name.replace("%", "%25")}]` : name}`) === urlHost(url)
}

export function toForm(f: Forwarder): Form {
  const protocol = f.protocol ?? "udp"
  const url = f.dohUrl ?? ""
  const doh = protocol === "doh"
  return {
    domain: f.domain ?? "",
    protocol,
    // The IP of the URL, when it has one: not a value to keep when the URL changes.
    address: doh && dohIP(url) ? "" : (f.address ?? ""),
    port: doh ? (f.port && String(f.port) !== dohPort(url) ? String(f.port) : "") : String(f.port || defaultPort[protocol]),
    tlsServerName: doh && isURLName(f.tlsServerName ?? "", url) ? "" : (f.tlsServerName ?? ""),
    tlsVerify: f.tlsVerify !== false,
    dohUrl: url,
  }
}

/** Body sent to the API: only the fields that make sense for the protocol. */
export function toInput(f: Form, base?: Forwarder): ForwarderInput {
  const p = f.protocol
  const input: ForwarderInput = { domain: f.domain.trim().replace(/\.$/, ""), protocol: p }
  const address = (p === "doh" && dohIP(f.dohUrl)) || f.address.trim()
  if (address) input.address = address
  if (f.port.trim()) input.port = Number(f.port)
  if (p === "dot" || p === "doh") input.tlsServerName = f.tlsServerName.trim()
  if (p === "doh") input.dohUrl = f.dohUrl.trim()
  if (p === "dot" || p === "doh") input.tlsVerify = f.tlsVerify
  if (base) {
    input.enabled = base.enabled !== false
    // Its place is the one in its group: another domain is another group, where it goes last.
    if (base.position !== undefined && (base.domain ?? "") === input.domain?.toLowerCase()) input.position = base.position
  }
  return input
}

export function validate(f: Form): Record<string, string> {
  const e: Record<string, string> = {}
  const address = f.address.trim()
  const domain = f.domain.trim()
  // As the server: "/" only in reverse zones (part of a /24, RFC 2317).
  const plain = /\.(in-addr|ip6)\.arpa\.?$/i.test(domain) ? domain.replace(/([a-z0-9_])\/(?=[a-z0-9_])/gi, "$1-") : domain
  if (domain && !/^[a-zA-Z0-9_]([a-zA-Z0-9_-]*[a-zA-Z0-9_])?(\.[a-zA-Z0-9_]([a-zA-Z0-9_-]*[a-zA-Z0-9_])?)*\.?$/.test(plain))
    e.domain = t("Nom de domaine non valide (ex. : corp.local).")
  if (f.protocol === "doh") {
    const url = f.dohUrl.trim()
    const host = urlHost(url)
    if (!/^https:\/\//i.test(url) || !host) e.dohUrl = t("Adresse https:// complète (ex. : https://dns.quad9.net/dns-query).")
    else if (!address && !isServerIP(host)) e.address = t("Indiquez l'IP du serveur : le nom dans l'URL ne peut pas être résolu sans elle.")
    if (address && !dohIP(url) && !isServerIP(address)) e.address = t("Adresse IP non valide.")
  } else {
    if (!address) e.address = t("Obligatoire.")
    else if (!isServerIP(address)) e.address = t("Adresse IP non valide (ex. : 9.9.9.9).")
  }
  const port = Number(f.port)
  if (f.port.trim() && (!Number.isInteger(port) || port < 1 || port > 65535)) e.port = t("Port entre 1 et 65535.")
  return e
}

export function TestResult({ result }: { result: ForwarderTest }) {
  const answers = result.answers ?? []
  return (
    <div
      aria-live="polite"
      className={cn(
        "space-y-2 rounded-lg border p-3 text-sm",
        result.ok ? "border-success/40 bg-success/5" : "border-destructive/40 bg-destructive/5",
      )}
    >
      <p className={cn("font-medium", result.ok ? "text-success" : "text-destructive")}>
        {result.ok
          ? `${t("Réponse en {ms}", { ms: formatLatency(result.latencyMs) })}${result.rcode ? ` · ${result.rcode}` : ""}`
          : t("Échec : {e}", { e: serverText(result.error) || t("pas de réponse") })}
      </p>
      {answers.length > 0 && (
        <pre className="overflow-x-auto font-mono text-xs leading-relaxed text-muted-foreground">{answers.join("\n")}</pre>
      )}
    </div>
  )
}

export function ForwarderDialog({
  open,
  onOpenChange,
  forwarder,
  defaultDomain = "",
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  /** null = new forwarder */
  forwarder: Forwarder | null
  defaultDomain?: string
}) {
  const qc = useQueryClient()
  const [form, setForm] = React.useState<Form>(() => emptyForm(defaultDomain))
  const [local, setLocal] = React.useState<Record<string, string>>({})

  const save = useMutation({
    mutationFn: (body: ForwarderInput) =>
      forwarder?.id
        ? api.put("/dns/forwarders/{id}", { params: { id: forwarder.id }, body })
        : api.post("/dns/forwarders", { body }),
    meta: { silent: true },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.forwarders })
      void qc.invalidateQueries({ queryKey: qk.dnsStatus })
      toast.success(forwarder ? t("Redirecteur modifié.") : t("Redirecteur ajouté."))
      onOpenChange(false)
    },
  })

  const test = useMutation({
    mutationFn: (body: ForwarderInput) => api.post("/dns/forwarders/test", { body }),
    meta: { silent: true },
  })

  React.useEffect(() => {
    if (open) {
      setForm(forwarder ? toForm(forwarder) : emptyForm(defaultDomain))
      setLocal({})
      save.reset()
      test.reset()
    }
    // Reset only when the dialog opens.
  }, [open])

  const set = (patch: Partial<Form>) => {
    setForm((f) => ({ ...f, ...patch }))
    // The local errors of the edited fields are outdated.
    setLocal((l) => {
      const keys = Object.keys(patch).filter((k) => k in l)
      if (keys.length === 0) return l
      const next = { ...l }
      for (const k of keys) delete next[k]
      return next
    })
    test.reset()
    if (save.isError) save.reset()
  }

  const setProtocol = (p: ForwarderProtocol) => {
    setForm((f) => {
      // Follow the protocol's default port unless the user typed another one.
      const wasDefault = !f.port || Number(f.port) === defaultPort[f.protocol]
      const address = (f.protocol === "doh" && dohIP(f.dohUrl)) || f.address
      // The URL names the server in DoH: a name typed for DoT would hide it.
      const tlsServerName = p === "doh" && f.protocol !== "doh" ? "" : f.tlsServerName
      return { ...f, protocol: p, address, tlsServerName, port: wasDefault ? (p === "doh" ? "" : String(defaultPort[p])) : f.port }
    })
    // Other fields, other checks: the previous test and errors no longer apply.
    setLocal({})
    test.reset()
    if (save.isError) save.reset()
  }

  const err = (k: string) => local[k] ?? fieldError(save.error, k) ?? fieldError(test.error, k)
  const known = ["domain", "protocol", "address", "port", "tlsServerName", "tlsVerify", "dohUrl"]

  const check = () => {
    const e = validate(form)
    setLocal(e)
    return Object.keys(e).length === 0
  }

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (check()) save.mutate(toInput(form, forwarder ?? undefined))
  }

  const runTest = () => {
    if (check()) test.mutate(toInput(form))
  }

  const p = form.protocol
  const tls = p === "dot" || p === "doh"
  // The URL already gives the IP: shown, but not typed twice.
  const urlIP = p === "doh" ? dohIP(form.dohUrl) : null

  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: form })
  return (
    <Dialog open={open} onOpenChange={requestOpenChange}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-lg">
        <form onSubmit={submit} className="space-y-4">
          <DialogHeader>
            <DialogTitle>{forwarder ? t("Modifier le redirecteur") : t("Ajouter un redirecteur")}</DialogTitle>
            <DialogDescription>{t("Serveur DNS à qui Leazone demande les noms qu'il ne connaît pas.")}</DialogDescription>
          </DialogHeader>

          {!forwarder && (
            <div className="space-y-2">
              <p className="text-xs font-medium text-muted-foreground">{t("Préréglages")}</p>
              <div className="flex flex-wrap gap-2">
                {presets.map((pr) => (
                  <Button
                    key={pr.label}
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      set(pr.form)
                      setLocal({})
                    }}
                  >
                    {pr.label}
                  </Button>
                ))}
              </div>
            </div>
          )}

          <Field
            label={t("Domaine (facultatif)")}
            htmlFor="fw-domain"
            help={t("Vide = redirecteur global. Ex. : corp.local pour envoyer ce domaine à un autre serveur.")}
            error={err("domain")}
          >
            <Input
              id="fw-domain"
              autoCapitalize="none"
              spellCheck={false}
              value={form.domain}
              onChange={(e) => set({ domain: e.target.value })}
              placeholder={t("tous les noms")}
            />
          </Field>
          {form.domain.trim() && <LocalZoneNotice domain={form.domain} />}

          <Field label={t("Protocole")} htmlFor="fw-protocol" error={err("protocol")}>
            <Select value={p} onValueChange={(v) => setProtocol(v as ForwarderProtocol)}>
              <SelectTrigger id="fw-protocol" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {protocols.map((x) => (
                  <SelectItem key={x} value={x}>
                    {protocolLongLabel[x]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>

          {p === "doh" && (
            <Field label={t("URL DoH")} htmlFor="fw-url" error={err("dohUrl")}>
              <Input
                id="fw-url"
                autoCapitalize="none"
                spellCheck={false}
                className="font-mono"
                value={form.dohUrl}
                onChange={(e) => set({ dohUrl: e.target.value })}
                placeholder="https://dns.quad9.net/dns-query"
              />
            </Field>
          )}

          <div className="grid gap-4 sm:grid-cols-[1fr_7rem]">
            <Field
              label={p === "doh" ? t("IP de démarrage") : t("Adresse IP")}
              htmlFor="fw-address"
              help={urlIP ? t("C'est l'IP de l'URL.") : p === "doh" ? t("IP du serveur de l'URL. Facultatif si l'URL contient déjà une IP.") : undefined}
              error={err("address")}
            >
              <Input
                id="fw-address"
                autoCapitalize="none"
                spellCheck={false}
                className="font-mono"
                value={urlIP ?? form.address}
                disabled={!!urlIP}
                onChange={(e) => set({ address: e.target.value })}
                placeholder="9.9.9.9"
              />
            </Field>
            <Field label={t("Port")} htmlFor="fw-port" error={err("port")}>
              <Input
                id="fw-port"
                inputMode="numeric"
                value={form.port}
                onChange={(e) => set({ port: e.target.value })}
                placeholder={p === "doh" ? dohPort(form.dohUrl) : String(defaultPort[p])}
              />
            </Field>
          </div>

          {tls && (
            <Field
              label={p === "doh" ? t("Nom TLS du serveur (facultatif)") : t("Nom TLS du serveur")}
              htmlFor="fw-tlsname"
              help={p === "doh" ? t("Seulement si le certificat porte un autre nom que celui de l'URL.") : t("Nom attendu dans le certificat, ex. : dns.quad9.net.")}
              error={err("tlsServerName")}
            >
              <Input
                id="fw-tlsname"
                autoCapitalize="none"
                spellCheck={false}
                className="font-mono"
                value={form.tlsServerName}
                onChange={(e) => set({ tlsServerName: e.target.value })}
                placeholder={p === "doh" ? (urlHost(form.dohUrl.trim()) ?? "dns.quad9.net") : "dns.quad9.net"}
              />
            </Field>
          )}

          {tls && (
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-3 rounded-lg border p-3">
                <Label htmlFor="fw-verify" className="flex flex-col items-start gap-0.5 font-normal">
                  <span className="font-medium">{t("Vérifier le certificat TLS")}</span>
                  <span className="text-xs text-muted-foreground">{t("Protège contre un faux serveur. Laissez activé.")}</span>
                </Label>
                <Switch id="fw-verify" checked={form.tlsVerify} onCheckedChange={(v) => set({ tlsVerify: v })} />
              </div>
              {!form.tlsVerify && (
                <p className="flex items-center gap-1.5 text-xs text-warning">
                  <TriangleAlert className="size-3.5" /> {t("Sans vérification, n'importe qui sur le chemin peut se faire passer pour ce serveur.")}
                </p>
              )}
            </div>
          )}

          {test.data && <TestResult result={test.data} />}
          {test.isError && <FormError message={formError(test.error, known)} />}
          <FormError message={formError(save.error, known)} />

          <DialogFooter className="gap-2 sm:justify-between">
            <Button type="button" variant="outline" onClick={runTest} disabled={test.isPending}>
              {test.isPending ? <Loader2 className="animate-spin" /> : <FlaskConical />}
              {t("Tester")}
            </Button>
            <div className="flex flex-col-reverse gap-2 sm:flex-row">
              <Button type="button" variant="ghost" onClick={() => requestOpenChange(false)}>
                {t("Annuler")}
              </Button>
              <Button type="submit" disabled={save.isPending}>
                {save.isPending && <Loader2 className="animate-spin" />}
                {forwarder ? t("Enregistrer") : t("Ajouter")}
              </Button>
            </div>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
