import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Activity, Loader2, SlidersHorizontal } from "lucide-react"
import { toast } from "sonner"
import { api, isApiError } from "@/api/client"
import { dnsSettingsQuery, dnsStatusQuery, qk } from "@/api/queries"
import type { DnsSettings } from "@/api/types"
import { Field, LoadError } from "@/components/form-field"
import { BlockSpinner } from "@/components/spinner"
import { StatusDot } from "@/components/status-dot"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { useUnsavedChanges } from "@/components/unsaved-changes"
import { t } from "@/lib/i18n"
import { hitRate, humanDuration, percent } from "@/lib/dns"
import { toastError } from "@/lib/errors"
import { isCidr, isIP, lines } from "@/lib/net"
import { WriteGuard } from "@/components/read-only"
import { CacheFlushForm } from "@/pages/dns/cache-flush"
import { DnsViewsCard } from "./dns-views-card"
import { TsigKeysCard } from "./tsig-keys-card"
import { LOCALE } from "@/lib/format"
import { useSyncedForm } from "@/lib/synced-form"
import { serverText } from "@/lib/server-text"

type ForwarderMode = NonNullable<DnsSettings["forwarderMode"]>
type NumKey = "cacheSize" | "cacheMinTtl" | "cacheMaxTtl" | "cacheNegativeMaxTtl" | "staleMaxAge"
type Form = Record<NumKey, string> & { recursionNetworks: string; extraListenAddresses: string; recursive: boolean; serveStale: boolean; rebindProtection: boolean; rebindExceptions: string; dot: boolean; doh: boolean; prefetch: boolean; forwarderMode: ForwarderMode; dns64: boolean; dns64Prefix: string; dns64Networks: string }

const limits: Record<NumKey, [number, number]> = {
  cacheSize: [0, 1_000_000],
  cacheMinTtl: [0, 86_400],
  cacheMaxTtl: [1, 604_800],
  cacheNegativeMaxTtl: [0, 86_400],
  staleMaxAge: [60, 604_800],
}

function toForm(s: DnsSettings): Form {
  return {
    cacheSize: String(s.cacheSize ?? 10000),
    cacheMinTtl: String(s.cacheMinTtl ?? 0),
    cacheMaxTtl: String(s.cacheMaxTtl ?? 86400),
    cacheNegativeMaxTtl: String(s.cacheNegativeMaxTtl ?? 300),
    recursionNetworks: (s.recursionNetworks ?? []).join("\n"),
    extraListenAddresses: (s.extraListenAddresses ?? []).join("\n"),
    recursive: s.recursive ?? false,
    serveStale: s.serveStale ?? true,
    staleMaxAge: String(s.staleMaxAge ?? 86400),
    rebindProtection: s.rebindProtection ?? false,
    dot: s.dot ?? false,
    doh: s.doh ?? false,
    rebindExceptions: (s.rebindExceptions ?? []).join("\n"),
    prefetch: s.prefetch ?? true,
    forwarderMode: s.forwarderMode ?? "order",
    dns64: s.dns64 ?? false,
    dns64Prefix: s.dns64Prefix ?? "64:ff9b::/96",
    dns64Networks: (s.dns64Networks ?? []).join("\n"),
  }
}

const fmt = new Intl.NumberFormat(LOCALE)

function secondsHint(v: string, extra?: string) {
  const n = Number(v)
  const h = v.trim() && Number.isFinite(n) ? `= ${humanDuration(n)}` : ""
  return [h, extra].filter(Boolean).join(". ")
}

export function DnsTab() {
  return (
    <div className="space-y-6">
      <DnsStatusCard />
      {/* The cache flush above is local to the node; the settings are replicated config. */}
      <WriteGuard block>
        <DnsSettingsForm />
      </WriteGuard>
      <WriteGuard block>
        <DnsViewsCard />
      </WriteGuard>
      <WriteGuard block>
        <TsigKeysCard />
      </WriteGuard>
    </div>
  )
}

function DnsStatusCard() {
  const status = useQuery(dnsStatusQuery)
  const s = status.data
  const listeners = s?.listeners ?? []
  const rate = hitRate(s?.cache?.hits, s?.cache?.misses)
  return (
    <Card data-testid="dns-status">
      <CardHeader>
        <CardTitle icon={Activity}>{t("État du serveur DNS")}</CardTitle>
        <CardDescription>
          {s?.port ? t("Port {n}. ", { n: s.port }) : ""}
          {t("Les adresses d'écoute viennent des interfaces où le DNS est activé.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        {status.isPending ? (
          <BlockSpinner />
        ) : status.isLoadingError ? (
          <LoadError error={status.error} onRetry={() => void status.refetch()} retrying={status.isFetching} />
        ) : (
          <>
            <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
              <Stat label={t("Entrées en cache")} value={fmt.format(s?.cache?.entries ?? 0)} />
              <Stat label={t("Trouvées en cache")} value={fmt.format(s?.cache?.hits ?? 0)} />
              <Stat label={t("Absentes du cache")} value={fmt.format(s?.cache?.misses ?? 0)} />
              <Stat label={t("Renouvelées à l'avance")} value={fmt.format(s?.cache?.prefetched ?? 0)} />
              <Stat label={t("Réponses périmées servies")} value={fmt.format(s?.cache?.stale ?? 0)} />
              <Stat label={t("Taux de cache")} value={rate === null ? "—" : percent(rate)} />
            </div>
            <div className="space-y-2">
              <p className="text-sm font-medium">{t("Écoute")}</p>
              {listeners.length === 0 ? (
                <p className="text-sm text-muted-foreground">
                  {t("Rien n'écoute : activez le DNS sur une interface qui a une adresse IP.")}
                </p>
              ) : (
                <ul className="divide-y rounded-lg border">
                  {listeners.map((l) => (
                    <li key={`${l.address}-${l.protocol}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-sm">
                      <StatusDot tone={l.state === "listening" ? "ok" : "error"} />
                      <span className="font-mono">{l.address}</span>
                      <span className="text-xs text-muted-foreground uppercase">{l.protocol}</span>
                      {l.interface && <span className="text-xs text-muted-foreground">{l.interface}</span>}
                      <span className={l.state === "listening" ? "ml-auto text-xs text-success" : "ml-auto text-xs text-destructive"}>
                        {l.state === "listening" ? t("écoute") : serverText(l.error) || t("erreur")}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </>
        )}
        <div className="space-y-2 border-t pt-4">
          <p className="text-sm font-medium">{t("Vider le cache")}</p>
          <CacheFlushForm className="sm:max-w-lg" />
        </div>
      </CardContent>
    </Card>
  )
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg border p-3">
      <div className="text-xl font-semibold tabular-nums">{value}</div>
      <div className="text-xs text-muted-foreground">{label}</div>
    </div>
  )
}

function DnsSettingsForm() {
  const qc = useQueryClient()
  const settings = useQuery(dnsSettingsQuery)
  const [form, setForm] = useSyncedForm<Form>(settings.data && toForm(settings.data))
  const [errors, setErrors] = React.useState<Record<string, string>>({})

  const save = useMutation({
    mutationFn: (body: DnsSettings) => api.put("/dns/settings", { body }),
    meta: { silent: true },
    onSuccess: (s) => {
      qc.setQueryData(qk.dnsSettings, s)
      setForm(toForm(s))
      void qc.invalidateQueries({ queryKey: qk.dnsStatus })
      setErrors({})
      toast.success(t("Paramètres DNS enregistrés."))
    },
    onError: (e) => {
      // Keys may point inside a list ("recursionNetworks[2]"): show them on the list field.
      const errs: Record<string, string> = {}
      if (isApiError(e) && e.errors)
        for (const [k, m] of Object.entries(e.errors)) {
          const base = k.split(/[.[]/)[0]
          errs[base] = errs[base] ? `${errs[base]} ${m}` : m
        }
      setErrors(errs)
      toastError(e)
    },
  })

  // Save / Cancel only make sense once something changed; leaving the page then asks first.
  const dirty = !!settings.data && !!form && JSON.stringify(form) !== JSON.stringify(toForm(settings.data))
  useUnsavedChanges(dirty)

  if (settings.isPending || !form)
    return settings.isError ? <LoadError error={settings.error} onRetry={() => void settings.refetch()} retrying={settings.isFetching} /> : <BlockSpinner />

  const set = <K extends keyof Form>(k: K, v: Form[K]) => setForm({ ...form, [k]: v })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const errs: Record<string, string> = {}
    const nums = {} as Record<NumKey, number>
    for (const k of Object.keys(limits) as NumKey[]) {
      const n = Number(form[k])
      const [min, max] = limits[k]
      if (!form[k].trim() || !Number.isInteger(n) || n < min || n > max) errs[k] = t("Entre {min} et {max}.", { min: fmt.format(min), max: fmt.format(max) })
      else nums[k] = n
    }
    if (!errs.cacheMinTtl && !errs.cacheMaxTtl && nums.cacheMinTtl > nums.cacheMaxTtl)
      errs.cacheMaxTtl = t("Doit être supérieur ou égal au TTL minimum.")
    const networks = lines(form.recursionNetworks)
    const badNet = networks.filter((n) => !isCidr(n))
    if (badNet.length) errs.recursionNetworks = t("Réseau non valide : {list} (format attendu : 192.168.1.0/24).", { list: badNet.join(", ") })
    const addrs = lines(form.extraListenAddresses)
    const badIp = addrs.filter((a) => !isIP(a))
    if (badIp.length) errs.extraListenAddresses = t("Adresse non valide : {list}.", { list: badIp.join(", ") })
    const networks64 = lines(form.dns64Networks)
    const bad64 = networks64.filter((n) => !isCidr(n))
    if (bad64.length) errs.dns64Networks = t("Réseau non valide : {list} (format attendu : 192.168.1.0/24).", { list: bad64.join(", ") })
    if (form.dns64 && !(isCidr(form.dns64Prefix.trim()) && form.dns64Prefix.includes(":"))) errs.dns64Prefix = t("Préfixe non valide (ex. : 64:ff9b::/96).")
    setErrors(errs)
    if (Object.keys(errs).length) return
    save.mutate({ ...nums, recursionNetworks: networks, extraListenAddresses: addrs, recursive: form.recursive, serveStale: form.serveStale, rebindProtection: form.rebindProtection, dot: form.dot, doh: form.doh, rebindExceptions: lines(form.rebindExceptions), prefetch: form.prefetch, forwarderMode: form.forwarderMode, dns64: form.dns64, dns64Prefix: form.dns64Prefix.trim(), dns64Networks: networks64 })
  }

  const cacheOff = form.cacheSize.trim() === "0"

  return (
    <form onSubmit={submit} noValidate>
      <Card>
        <CardHeader>
          <CardTitle icon={SlidersHorizontal}>{t("Réglages DNS")}</CardTitle>
          <CardDescription>{t("Cache, accès à la résolution externe et adresses d'écoute.")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-8">
          <div className="grid gap-6 sm:grid-cols-2">
            <Field
              label={t("Taille du cache (entrées)")}
              htmlFor="dns-cache-size"
              help={cacheOff ? t("0 = cache désactivé.") : t("0 désactive le cache.")}
              error={errors.cacheSize}
            >
              <Input id="dns-cache-size" inputMode="numeric" value={form.cacheSize} onChange={(e) => set("cacheSize", e.target.value)} />
            </Field>
            <div className="hidden sm:block" />
            <Field
              label={t("TTL minimum (secondes)")}
              htmlFor="dns-min-ttl"
              help={secondsHint(form.cacheMinTtl, t("Une réponse reste au moins ce temps en cache"))}
              error={errors.cacheMinTtl}
            >
              <Input id="dns-min-ttl" inputMode="numeric" value={form.cacheMinTtl} onChange={(e) => set("cacheMinTtl", e.target.value)} />
            </Field>
            <Field
              label={t("TTL maximum (secondes)")}
              htmlFor="dns-max-ttl"
              help={secondsHint(form.cacheMaxTtl, t("Une réponse ne reste jamais plus longtemps"))}
              error={errors.cacheMaxTtl}
            >
              <Input id="dns-max-ttl" inputMode="numeric" value={form.cacheMaxTtl} onChange={(e) => set("cacheMaxTtl", e.target.value)} />
            </Field>
            <Field
              label={t("TTL négatif maximum (secondes)")}
              htmlFor="dns-neg-ttl"
              help={secondsHint(form.cacheNegativeMaxTtl, t("Durée max. en cache d'un « nom inconnu »"))}
              error={errors.cacheNegativeMaxTtl}
            >
              <Input
                id="dns-neg-ttl"
                inputMode="numeric"
                value={form.cacheNegativeMaxTtl}
                onChange={(e) => set("cacheNegativeMaxTtl", e.target.value)}
              />
            </Field>
          </div>

          <div className="flex items-start gap-3">
            <Switch id="dns-prefetch" checked={form.prefetch} onCheckedChange={(v) => set("prefetch", v)} className="mt-0.5" />
            <div className="space-y-1">
              <label htmlFor="dns-prefetch" className="text-sm font-medium">
                {t("Renouveler le cache avant expiration")}
              </label>
              <p className="text-sm text-muted-foreground">
                {t("Un nom encore demandé à la fin de sa durée de vie est redemandé en arrière-plan : la réponse suivante est immédiate.")}
              </p>
            </div>
          </div>

          <div className="space-y-4">
            <div className="flex items-start gap-3">
              <Switch id="dns-stale" checked={form.serveStale} onCheckedChange={(v) => set("serveStale", v)} className="mt-0.5" />
              <div className="space-y-1">
                <label htmlFor="dns-stale" className="text-sm font-medium">
                  {t("Répondre avec le cache périmé si Internet est coupé")}
                </label>
                <p className="text-sm text-muted-foreground">
                  {t(
                    "Quand les redirecteurs ne répondent pas, Leazone donne la dernière réponse connue, même si sa durée de vie est dépassée. Les noms bloqués le restent.",
                  )}
                </p>
              </div>
            </div>
            {(form.serveStale || errors.staleMaxAge) && (
              <Field
                label={t("Âge maximum d'une réponse périmée (secondes)")}
                htmlFor="dns-stale-max"
                help={secondsHint(form.staleMaxAge, t("Compté depuis la fin de sa durée de vie"))}
                error={errors.staleMaxAge}
                className="sm:max-w-sm"
              >
                <Input
                  id="dns-stale-max"
                  inputMode="numeric"
                  value={form.staleMaxAge}
                  onChange={(e) => set("staleMaxAge", e.target.value)}
                />
              </Field>
            )}
          </div>

          <Field
            label={t("Ordre des redirecteurs globaux")}
            htmlFor="dns-forwarder-mode"
            help={
              form.forwarderMode === "fastest"
                ? t(
                    "Leazone mesure chaque redirecteur toutes les 30 secondes et utilise le plus rapide. S'il ne répond pas, il passe au suivant. Les redirecteurs conditionnels gardent leur ordre.",
                  )
                : t("Le premier de la liste est utilisé ; les suivants ne servent que s'il ne répond pas.")
            }
            error={errors.forwarderMode}
          >
            <Select value={form.forwarderMode} onValueChange={(v) => set("forwarderMode", v as ForwarderMode)}>
              <SelectTrigger id="dns-forwarder-mode" className="w-full sm:max-w-sm">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="order">{t("L'ordre de la liste")}</SelectItem>
                <SelectItem value="fastest">{t("Le plus rapide d'abord")}</SelectItem>
              </SelectContent>
            </Select>
          </Field>

          <div className="flex items-start gap-3">
            <Switch id="dns-recursive" checked={form.recursive} onCheckedChange={(v) => set("recursive", v)} className="mt-0.5" />
            <div className="space-y-1">
              <label htmlFor="dns-recursive" className="text-sm font-medium">
                {t("Résolution récursive (sans redirecteur)")}
              </label>
              <p className="text-sm text-muted-foreground">
                {t(
                  "Leazone interroge lui-même les serveurs racine, puis les serveurs de chaque domaine, au lieu de passer par les redirecteurs globaux (qui sont alors ignorés). Les redirecteurs conditionnels restent utilisés. Il faut que le serveur puisse sortir en UDP et TCP 53 vers Internet.",
                )}
              </p>
            </div>
          </div>

          <div className="flex items-start gap-3">
            <Switch id="dns-dot" checked={form.dot} onCheckedChange={(v) => set("dot", v)} className="mt-0.5" />
            <div className="space-y-1">
              <label htmlFor="dns-dot" className="text-sm font-medium">
                {t("DNS chiffré par TLS (DoT, port 853)")}
              </label>
              <p className="text-sm text-muted-foreground">
                {t("Pour le « DNS privé » d'Android, par exemple. Réservé aux réseaux autorisés ci-dessous. Il faut un certificat HTTPS reconnu par les appareils.")}
              </p>
            </div>
          </div>

          <div className="flex items-start gap-3">
            <Switch id="dns-doh" checked={form.doh} onCheckedChange={(v) => set("doh", v)} className="mt-0.5" />
            <div className="space-y-1">
              <label htmlFor="dns-doh" className="text-sm font-medium">
                {t("DNS chiffré par HTTPS (DoH)")}
              </label>
              <p className="text-sm text-muted-foreground">
                {t("Adresse à donner aux navigateurs : {url}. Mêmes réseaux et même certificat que ci-dessus.", { url: `${window.location.origin}/dns-query` })}
              </p>
            </div>
          </div>

          <div className="space-y-4">
            <div className="flex items-start gap-3">
              <Switch id="dns-rebind" checked={form.rebindProtection} onCheckedChange={(v) => set("rebindProtection", v)} className="mt-0.5" />
              <div className="space-y-1">
                <label htmlFor="dns-rebind" className="text-sm font-medium">
                  {t("Refuser les adresses privées données par Internet")}
                </label>
                <p className="text-sm text-muted-foreground">
                  {t(
                    "Un nom d'Internet ne peut plus mener à un appareil du réseau local. Vos zones et les redirecteurs conditionnels ne sont pas concernés.",
                  )}
                </p>
              </div>
            </div>
            {(form.rebindProtection || errors.rebindExceptions) && (
              <Field
                label={t("Domaines qui gardent leurs adresses privées")}
                htmlFor="dns-rebind-ok"
                help={t("Un domaine par ligne, sous-domaines compris. Ex. : plex.direct, ou votre domaine public s'il a des adresses internes.")}
                error={errors.rebindExceptions}
              >
                <Textarea
                  id="dns-rebind-ok"
                  rows={3}
                  className="font-mono text-sm"
                  spellCheck={false}
                  placeholder="plex.direct"
                  value={form.rebindExceptions}
                  onChange={(e) => set("rebindExceptions", e.target.value)}
                />
              </Field>
            )}
          </div>

          <div className="space-y-4">
            <div className="flex items-start gap-3">
              <Switch id="dns-64" checked={form.dns64} onCheckedChange={(v) => set("dns64", v)} className="mt-0.5" />
              <div className="space-y-1">
                <label htmlFor="dns-64" className="text-sm font-medium">
                  {t("DNS64 : donner des adresses IPv6 aux serveurs en IPv4")}
                </label>
                <p className="text-sm text-muted-foreground">
                  {t("Pour un réseau d'appareils en IPv6 seul. Il faut aussi une passerelle NAT64 (souvent le routeur) qui utilise le même préfixe.")}
                </p>
              </div>
            </div>
            {(form.dns64 || errors.dns64Prefix || errors.dns64Networks) && (
              <>
                <Field
                  label={t("Préfixe de la passerelle NAT64")}
                  htmlFor="dns-64-prefix"
                  help={t(
                    "Le même que sur la passerelle. 64:ff9b::/96 ne mène qu'à Internet : pour joindre aussi vos appareils en IPv4 privé, utilisez un préfixe à vous.",
                  )}
                  error={errors.dns64Prefix}
                >
                  <Input
                    id="dns-64-prefix"
                    className="font-mono sm:max-w-sm"
                    spellCheck={false}
                    placeholder="64:ff9b::/96"
                    value={form.dns64Prefix}
                    onChange={(e) => set("dns64Prefix", e.target.value)}
                  />
                </Field>
                <Field
                  label={t("Réseaux concernés (facultatif)")}
                  htmlFor="dns-64-networks"
                  help={t("Un réseau par ligne : ceux des appareils en IPv6 seul. Vide = tous les clients.")}
                  error={errors.dns64Networks}
                >
                  <Textarea
                    id="dns-64-networks"
                    rows={3}
                    className="font-mono text-sm"
                    spellCheck={false}
                    placeholder="fd00:64::/64"
                    value={form.dns64Networks}
                    onChange={(e) => set("dns64Networks", e.target.value)}
                  />
                </Field>
              </>
            )}
          </div>

          <Field
            label={t("Réseaux autorisés pour la récursion")}
            htmlFor="dns-recursion"
            help={t("Un réseau par ligne. Les zones locales répondent à tout le monde ; seuls ces réseaux peuvent résoudre des noms externes.")}
            error={errors.recursionNetworks}
          >
            <Textarea
              id="dns-recursion"
              rows={4}
              className="font-mono text-sm"
              spellCheck={false}
              placeholder={"192.168.0.0/16\n10.0.0.0/8"}
              value={form.recursionNetworks}
              onChange={(e) => set("recursionNetworks", e.target.value)}
            />
          </Field>

          <Field
            label={t("Adresses d'écoute supplémentaires")}
            htmlFor="dns-extra"
            help={t("Une IP par ligne, en plus des interfaces activées. Ex. : 127.0.0.1 pour l'hôte lui-même.")}
            error={errors.extraListenAddresses}
          >
            <Textarea
              id="dns-extra"
              rows={3}
              className="font-mono text-sm"
              spellCheck={false}
              placeholder="127.0.0.1"
              value={form.extraListenAddresses}
              onChange={(e) => set("extraListenAddresses", e.target.value)}
            />
          </Field>
        </CardContent>
        <CardFooter className="justify-end gap-2 border-t pt-6">
          <Button
            type="button"
            variant="ghost"
            disabled={!dirty || save.isPending}
            onClick={() => {
              if (settings.data) setForm(toForm(settings.data))
              setErrors({})
            }}
          >
            {t("Annuler")}
          </Button>
          <Button type="submit" disabled={!dirty || save.isPending}>
            {save.isPending && <Loader2 className="animate-spin" />}
            {t("Enregistrer")}
          </Button>
        </CardFooter>
      </Card>
    </form>
  )
}
