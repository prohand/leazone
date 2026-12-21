import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Bell, Loader2, Mail, Plus, ScrollText, Send, Smartphone, Trash2, Webhook } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { NotifyChannelInput, NotifyChannelType, NotifyChannelView, NotifyView } from "@/api/types"
import { Field, FormError, LoadError } from "@/components/form-field"
import { HelpTip } from "@/components/help-tip"
import { BlockSpinner } from "@/components/spinner"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useUnsavedChanges } from "@/components/unsaved-changes"
import { fieldError, formError, toastError } from "@/lib/errors"
import { parsePort } from "@/lib/net"
import { useSyncedForm } from "@/lib/synced-form"

const MAX_CHANNELS = 10

const TYPES: { type: NotifyChannelType; title: string; help: string; icon: React.ElementType }[] = [
  { type: "email", title: "E-mail", help: "Message envoyé par votre serveur SMTP.", icon: Mail },
  { type: "ntfy", title: "ntfy", help: "Notification sur le téléphone avec l'application ntfy.", icon: Smartphone },
  { type: "webhook", title: "Webhook", help: "Message JSON envoyé à une adresse (Slack, Mattermost, Discord…).", icon: Webhook },
  { type: "syslog", title: "Syslog", help: "Ligne envoyée à un serveur syslog (RFC 5424).", icon: ScrollText },
]

const typeInfo = (t: NotifyChannelType) => TYPES.find((x) => x.type === t) ?? TYPES[0]

type ChannelForm = {
  key: string
  id: string // "" until saved
  type: NotifyChannelType
  name: string
  enabled: boolean
  url: string
  header: string
  topic: string
  host: string
  port: string
  security: "starttls" | "tls" | "none"
  username: string
  from: string
  to: string
  protocol: "udp" | "tcp"
  secret: string
  secretSet: boolean
  clearSecret: boolean
}

type Form = { channels: ChannelForm[]; events: Record<string, boolean>; cooldown: string }

let seq = 0
const newKey = () => `c${++seq}`

function channelForm(c: NotifyChannelView): ChannelForm {
  return {
    key: c.id || newKey(),
    id: c.id ?? "",
    type: c.type,
    name: c.name ?? "",
    enabled: !!c.enabled,
    url: c.url ?? "",
    header: c.header ?? "",
    topic: c.topic ?? "",
    host: c.host ?? "",
    port: c.port ? String(c.port) : "",
    security: c.security ?? "starttls",
    username: c.username ?? "",
    from: c.from ?? "",
    to: (c.to ?? []).join("\n"),
    protocol: c.protocol ?? "udp",
    secret: "",
    secretSet: !!c.secretSet,
    clearSecret: false,
  }
}

function emptyChannel(type: NotifyChannelType): ChannelForm {
  return {
    ...channelForm({ id: "", type, name: typeInfo(type).title, enabled: true, secretSet: false }),
    key: newKey(),
    url: type === "ntfy" ? "https://ntfy.sh" : "",
  }
}

function toForm(v: NotifyView): Form {
  return {
    channels: (v.settings.channels ?? []).map(channelForm),
    events: { ...(v.settings.events ?? {}) },
    cooldown: String(v.settings.cooldownMinutes ?? 30),
  }
}

/** What the server needs for one channel (only the fields of its type). */
function channelInput(c: ChannelForm): NotifyChannelInput {
  const base = {
    id: c.id,
    type: c.type,
    name: c.name.trim(),
    enabled: c.enabled,
    secret: c.secret.trim() || undefined,
    clearSecret: c.clearSecret || undefined,
  }
  const port = parsePort(c.port) ?? 0
  switch (c.type) {
    case "webhook":
      // No header: no secret to keep either.
      return { ...base, url: c.url.trim(), header: c.header.trim(), clearSecret: c.clearSecret || !c.header.trim() || undefined }
    case "ntfy":
      return { ...base, url: c.url.trim(), topic: c.topic.trim() }
    case "email":
      return {
        ...base,
        host: c.host.trim(),
        port,
        security: c.security,
        username: c.username.trim(),
        from: c.from.trim(),
        to: c.to
          .split(/[\s,;]+/)
          .map((t) => t.trim())
          .filter(Boolean),
      }
    case "syslog":
      return { ...base, host: c.host.trim(), port, protocol: c.protocol }
  }
}

/** Error of the port field, for the channels that have one. */
const portError = (c: ChannelForm) =>
  (c.type === "email" || c.type === "syslog") && parsePort(c.port) === null ? "Nombre entre 1 et 65535, ou vide." : undefined

/** Comparable state of a channel (the local key and the typed secret excluded). */
const savedShape = (c: ChannelForm) => JSON.stringify({ ...c, key: "" })

export function NotificationsTab() {
  const q = useQuery({ queryKey: qk.notifications, queryFn: () => api.get("/settings/notifications") })
  if (q.isPending) return <BlockSpinner />
  if (q.isError) return <LoadError error={q.error} onRetry={() => void q.refetch()} retrying={q.isFetching} />
  return <NotificationsForm view={q.data} />
}

function NotificationsForm({ view }: { view: NotifyView }) {
  const qc = useQueryClient()
  const saved = React.useMemo(() => toForm(view), [view])
  const [form, setForm] = useSyncedForm(saved)
  const [cooldownError, setCooldownError] = React.useState("")
  const [showPorts, setShowPorts] = React.useState(false)
  const savedById = React.useMemo(() => new Map(saved.channels.map((c) => [c.id, savedShape(c)])), [saved])
  const dirty = JSON.stringify({ ...form, channels: form.channels.map(savedShape) }) !==
    JSON.stringify({ ...saved, channels: saved.channels.map(savedShape) })
  useUnsavedChanges(dirty)

  const save = useMutation({
    mutationFn: (body: { channels: NotifyChannelInput[]; events: Record<string, boolean>; cooldownMinutes: number }) =>
      api.put("/settings/notifications", { body }),
    meta: { silent: true },
    onSuccess: (v) => {
      qc.setQueryData(qk.notifications, v)
      // Secrets are never shown again.
      setForm(toForm(v))
      toast.success("Notifications enregistrées.")
    },
    onError: (e) => toastError(e),
  })

  const test = useMutation({
    mutationFn: (c: ChannelForm) => api.post("/settings/notifications/test", { body: { channelId: c.id } }),
    meta: { silent: true },
    onSuccess: (r, c) => {
      if (r.ok) toast.success(`Message de test envoyé par « ${c.name} ».`, { description: "Vérifiez qu'il est bien arrivé." })
      else toast.error(`Échec de l'envoi par « ${c.name} »`, { description: r.error })
    },
    onError: (e) => toastError(e),
  })

  const setChannel = (key: string, patch: Partial<ChannelForm>) =>
    setForm((f) => ({ ...f, channels: f.channels.map((c) => (c.key === key ? { ...c, ...patch } : c)) }))

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const cd = Number(form.cooldown)
    const badCooldown = !Number.isInteger(cd) || cd < 1 || cd > 1440
    setCooldownError(badCooldown ? "Entre 1 et 1440 minutes." : "")
    setShowPorts(true)
    if (badCooldown || form.channels.some(portError)) return
    save.mutate({ channels: form.channels.map(channelInput), events: form.events, cooldownMinutes: cd })
  }

  const err = save.error
  const channelFieldErr = (i: number, f: string) => fieldError(err, `channels.${i}.${f}`)
  const shown = (k: string) => k.startsWith("channels.") || k === "cooldownMinutes"

  return (
    // noValidate: no native (English) bubbles, the server checks show French messages.
    <form data-testid="notify-form" onSubmit={submit} noValidate className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Bell className="size-5" /> Canaux d'envoi
          </CardTitle>
          <CardDescription>
            Où Leazone prévient les administrateurs quand quelque chose ne va pas. Plusieurs canaux peuvent être actifs
            en même temps. En haute disponibilité, ces réglages sont partagés par les deux nœuds.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {form.channels.length === 0 && (
            <p className="text-sm text-muted-foreground">Aucun canal : ajoutez-en un pour recevoir les alertes.</p>
          )}
          {form.channels.map((c, i) => {
            const changed = !c.id || savedById.get(c.id) !== savedShape(c) || c.secret !== ""
            return (
              <ChannelCard
                key={c.key}
                c={c}
                index={i}
                error={(f) => (f === "port" && showPorts && portError(c)) || channelFieldErr(i, f)}
                onChange={(patch) => setChannel(c.key, patch)}
                onRemove={() => setForm((f) => ({ ...f, channels: f.channels.filter((x) => x.key !== c.key) }))}
                testDisabledReason={changed ? "Enregistrez d'abord le canal pour le tester." : undefined}
                testing={test.isPending && test.variables?.key === c.key}
                onTest={() => test.mutate(c)}
              />
            )
          })}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button type="button" variant="outline" disabled={form.channels.length >= MAX_CHANNELS}>
                <Plus /> Ajouter un canal
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" className="w-80">
              {TYPES.map((t) => (
                <DropdownMenuItem
                  key={t.type}
                  onSelect={() => setForm((f) => ({ ...f, channels: [...f.channels, emptyChannel(t.type)] }))}
                >
                  <t.icon />
                  <span className="flex flex-col">
                    <span className="font-medium">{t.title}</span>
                    <span className="text-xs text-muted-foreground">{t.help}</span>
                  </span>
                </DropdownMenuItem>
              ))}
            </DropdownMenuContent>
          </DropdownMenu>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Événements</CardTitle>
          <CardDescription>
            Choisissez ce qui doit être envoyé. Quand le problème disparaît, un second message le dit (si l'événement
            s'y prête).
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <div className="grid gap-4 md:grid-cols-2">
            {(view.events ?? []).map((ev) => {
              const id = `notify-ev-${ev.type}`
              return (
                <div key={ev.type} className="flex items-start gap-3">
                  <Checkbox
                    id={id}
                    className="mt-0.5"
                    checked={form.events[ev.type] ?? true}
                    onCheckedChange={(v) => setForm((f) => ({ ...f, events: { ...f.events, [ev.type]: v === true } }))}
                  />
                  <Label htmlFor={id} className="flex flex-col items-start gap-0.5 font-normal">
                    <span className="font-medium">{ev.title}</span>
                    <span className="text-xs text-muted-foreground">{ev.help}</span>
                  </Label>
                </div>
              )
            })}
          </div>
          <Field
            label={
              <span className="inline-flex items-center gap-1.5">
                Délai avant de renvoyer la même alerte (minutes)
                <HelpTip label="Aide sur le délai">
                  Évite d'être inondé : une même alerte (par exemple la même étendue) n'est pas renvoyée avant ce délai,
                  même si le problème revient entre-temps.
                </HelpTip>
              </span>
            }
            htmlFor="notify-cooldown"
            help="30 minutes conseillé."
            error={cooldownError || fieldError(err, "cooldownMinutes")}
            className="max-w-xs"
          >
            <Input
              id="notify-cooldown"
              inputMode="numeric"
              value={form.cooldown}
              onChange={(e) => setForm((f) => ({ ...f, cooldown: e.target.value }))}
            />
          </Field>
          <p className="text-xs text-muted-foreground">
            En haute disponibilité, les alertes qui concernent tout le cluster (étendue pleine, certificat, témoin) sont
            envoyées par le primaire seulement. Celles d'un seul nœud (autre nœud injoignable, redirecteur, liste de
            blocage, sauvegarde, changement de rôle) sont envoyées par le nœud concerné, dont le nom figure dans le
            message.
          </p>
          <FormError message={formError(err, shown)} />
        </CardContent>
        <CardFooter className="justify-end gap-2 border-t pt-6">
          <Button
            type="button"
            variant="ghost"
            disabled={!dirty || save.isPending}
            onClick={() => {
              setForm(toForm(view))
              setCooldownError("")
              setShowPorts(false)
              save.reset()
            }}
          >
            Annuler
          </Button>
          <Button type="submit" disabled={!dirty || save.isPending}>
            {save.isPending && <Loader2 className="animate-spin" />}
            Enregistrer
          </Button>
        </CardFooter>
      </Card>
    </form>
  )
}

function ChannelCard({
  c,
  index,
  error,
  onChange,
  onRemove,
  testDisabledReason,
  testing,
  onTest,
}: {
  c: ChannelForm
  index: number
  error: (field: string) => string | undefined
  onChange: (patch: Partial<ChannelForm>) => void
  onRemove: () => void
  testDisabledReason?: string
  testing: boolean
  onTest: () => void
}) {
  const info = typeInfo(c.type)
  const id = (f: string) => `notify-${index}-${f}`
  const secretKept = c.secretSet && !c.clearSecret
  const testButton = (
    <Button type="button" variant="outline" size="sm" onClick={onTest} disabled={!!testDisabledReason || testing}>
      {testing ? <Loader2 className="animate-spin" /> : <Send />} Tester
    </Button>
  )

  const secretField = (label: string, help: string, optional: boolean) => (
    <Field
      label={label}
      htmlFor={id("secret")}
      help={
        <>
          {help}
          {secretKept && optional && (
            <>
              {" "}
              <button type="button" className="underline underline-offset-4" onClick={() => onChange({ clearSecret: true, secret: "" })}>
                Effacer la valeur enregistrée
              </button>
            </>
          )}
        </>
      }
      error={error("secret")}
    >
      <Input
        id={id("secret")}
        type="password"
        autoComplete="new-password"
        spellCheck={false}
        className="font-mono"
        placeholder={secretKept ? "Enregistré : laisser vide pour le garder" : optional ? "Facultatif" : ""}
        value={c.secret}
        onChange={(e) => onChange({ secret: e.target.value, clearSecret: false })}
      />
    </Field>
  )

  return (
    <section className="space-y-4 rounded-md border p-4" aria-label={`Canal ${c.name || info.title}`}>
      <div className="flex flex-wrap items-center gap-3">
        <info.icon className="size-5 shrink-0 text-muted-foreground" aria-hidden />
        <span className="text-sm font-medium">{info.title}</span>
        <label className="ml-auto flex items-center gap-2 text-sm">
          <Switch checked={c.enabled} onCheckedChange={(v) => onChange({ enabled: v })} />
          Actif
        </label>
        {testDisabledReason ? (
          <Tooltip>
            <TooltipTrigger asChild>
              <span tabIndex={0}>{testButton}</span>
            </TooltipTrigger>
            <TooltipContent>{testDisabledReason}</TooltipContent>
          </Tooltip>
        ) : (
          testButton
        )}
        <Button type="button" variant="ghost" size="icon-sm" aria-label={`Retirer le canal ${c.name}`} onClick={onRemove}>
          <Trash2 />
        </Button>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Nom" htmlFor={id("name")} help="Pour le reconnaître dans la liste." error={error("name")}>
          <Input id={id("name")} value={c.name} maxLength={60} onChange={(e) => onChange({ name: e.target.value })} />
        </Field>

        {c.type === "webhook" && (
          <>
            <Field label="Adresse" htmlFor={id("url")} help="Le message est envoyé en JSON (POST)." error={error("url")}>
              <Input
                id={id("url")}
                spellCheck={false}
                className="font-mono"
                placeholder="https://hooks.exemple.fr/…"
                value={c.url}
                onChange={(e) => onChange({ url: e.target.value })}
              />
            </Field>
            <Field
              label="En-tête du secret"
              htmlFor={id("header")}
              help="Facultatif. Ex. Authorization ou X-Webhook-Secret."
              error={error("header")}
            >
              <Input
                id={id("header")}
                spellCheck={false}
                className="font-mono"
                value={c.header}
                onChange={(e) => onChange({ header: e.target.value })}
              />
            </Field>
            {/* No header: the saved secret is removed at save time. */}
            {c.header.trim() !== "" &&
              secretField("Valeur de l'en-tête", "Secret, jamais réaffiché. Ex. « Bearer abc123 ».", false)}
          </>
        )}

        {c.type === "ntfy" && (
          <>
            <Field label="Serveur" htmlFor={id("url")} help="https://ntfy.sh ou votre serveur ntfy." error={error("url")}>
              <Input
                id={id("url")}
                spellCheck={false}
                className="font-mono"
                value={c.url}
                onChange={(e) => onChange({ url: e.target.value })}
              />
            </Field>
            <Field
              label="Sujet"
              htmlFor={id("topic")}
              help="Le même que dans l'application. Sur ntfy.sh, choisissez un nom difficile à deviner."
              error={error("topic")}
            >
              <Input
                id={id("topic")}
                spellCheck={false}
                className="font-mono"
                placeholder="leazone-alertes-7f3k"
                value={c.topic}
                onChange={(e) => onChange({ topic: e.target.value })}
              />
            </Field>
            {secretField("Jeton d'accès", "Pour un sujet protégé : jeton « tk_… » ou « utilisateur:mot de passe ».", true)}
          </>
        )}

        {c.type === "email" && (
          <>
            <Field label="Serveur SMTP" htmlFor={id("host")} error={error("host")}>
              <Input
                id={id("host")}
                spellCheck={false}
                placeholder="smtp.exemple.fr"
                value={c.host}
                onChange={(e) => onChange({ host: e.target.value })}
              />
            </Field>
            <div className="grid grid-cols-2 gap-4">
              <Field label="Chiffrement" htmlFor={id("security")} error={error("security")}>
                <Select value={c.security} onValueChange={(v) => onChange({ security: v as ChannelForm["security"] })}>
                  <SelectTrigger id={id("security")} className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="starttls">STARTTLS (587)</SelectItem>
                    <SelectItem value="tls">TLS (465)</SelectItem>
                    <SelectItem value="none">Aucun (25)</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
              <Field label="Port" htmlFor={id("port")} help="Vide : port habituel." error={error("port")}>
                <Input
                  id={id("port")}
                  inputMode="numeric"
                  value={c.port}
                  onChange={(e) => onChange({ port: e.target.value })}
                />
              </Field>
            </div>
            <Field label="Identifiant" htmlFor={id("username")} help="Vide si le serveur n'en demande pas." error={error("username")}>
              <Input
                id={id("username")}
                autoComplete="off"
                spellCheck={false}
                value={c.username}
                onChange={(e) => onChange({ username: e.target.value })}
              />
            </Field>
            {c.username.trim() !== "" && secretField("Mot de passe", "Jamais réaffiché.", false)}
            <Field label="Expéditeur" htmlFor={id("from")} error={error("from")}>
              <Input
                id={id("from")}
                spellCheck={false}
                placeholder="Leazone <leazone@exemple.fr>"
                value={c.from}
                onChange={(e) => onChange({ from: e.target.value })}
              />
            </Field>
            <Field label="Destinataires" htmlFor={id("to")} help="Une adresse par ligne (10 au maximum)." error={error("to")}>
              <Textarea
                id={id("to")}
                rows={2}
                spellCheck={false}
                placeholder="admin@exemple.fr"
                value={c.to}
                onChange={(e) => onChange({ to: e.target.value })}
              />
            </Field>
          </>
        )}

        {c.type === "syslog" && (
          <>
            <Field label="Serveur syslog" htmlFor={id("host")} error={error("host")}>
              <Input
                id={id("host")}
                spellCheck={false}
                placeholder="192.168.1.10"
                value={c.host}
                onChange={(e) => onChange({ host: e.target.value })}
              />
            </Field>
            <div className="grid grid-cols-2 gap-4">
              <Field label="Protocole" htmlFor={id("protocol")} error={error("protocol")}>
                <Select value={c.protocol} onValueChange={(v) => onChange({ protocol: v as ChannelForm["protocol"] })}>
                  <SelectTrigger id={id("protocol")} className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="udp">UDP</SelectItem>
                    <SelectItem value="tcp">TCP</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
              <Field label="Port" htmlFor={id("port")} help="Vide : 514." error={error("port")}>
                <Input
                  id={id("port")}
                  inputMode="numeric"
                  value={c.port}
                  onChange={(e) => onChange({ port: e.target.value })}
                />
              </Field>
            </div>
          </>
        )}
      </div>
    </section>
  )
}
