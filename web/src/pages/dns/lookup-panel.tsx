import * as React from "react"
import { useMutation } from "@tanstack/react-query"
import { Loader2, Search } from "lucide-react"
import { api } from "@/api/client"
import type { LookupResult } from "@/api/types"
import { Field } from "@/components/form-field"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { formatLatency, lookupTypes } from "@/lib/dns"
import { errorMessage, fieldError } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { isIP, reverseName } from "@/lib/net"
import { cn } from "@/lib/utils"
import { serverText } from "@/lib/server-text"

type LookupType = (typeof lookupTypes)[number]

const sourceLabel: Record<NonNullable<LookupResult["source"]>, string> = {
  local: t("Zone locale"),
  cache: "Cache",
  stale: t("Cache périmé"),
  forwarder: t("Redirecteur"),
  blocked: t("Bloqué"),
  safesearch: t("Recherche sécurisée"),
  refused: t("Refusé"),
  error: t("Erreur"),
}

function RcodeBadge({ rcode }: { rcode?: string }) {
  const r = (rcode ?? "").toUpperCase()
  const cls =
    r === "NOERROR"
      ? "border-success/40 text-success"
      : r === "NXDOMAIN"
        ? "border-warning/50 text-warning"
        : "border-destructive/40 text-destructive"
  return (
    <Badge variant="outline" className={cn("font-mono", cls)}>
      {r || "?"}
    </Badge>
  )
}

export function LookupResultView({ result }: { result: LookupResult }) {
  const answers = result.answers ?? []
  const authority = result.authority ?? []
  const src = result.source ?? "error"
  return (
    <div className="space-y-3 rounded-lg border p-3" aria-live="polite">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <RcodeBadge rcode={result.rcode} />
        {result.view && <Badge variant="outline">{t("Vue {name}", { name: result.view })}</Badge>}
        <Badge
          variant={src === "refused" || src === "error" ? "destructive" : src === "blocked" ? "outline" : "secondary"}
          className={cn(src === "blocked" && "border-warning/50 text-warning")}
        >
          {sourceLabel[src] ?? src}
          {src === "forwarder" && result.forwarder ? ` · ${serverText(result.forwarder)}` : ""}
        </Badge>
        {result.latencyMs !== undefined && (
          <span className="text-muted-foreground tabular-nums">{formatLatency(result.latencyMs)}</span>
        )}
      </div>
      {src === "blocked" && (
        <p className="text-xs text-muted-foreground">
          {t(
            "Nom bloqué par le module Blocage (liste ou liste noire) : les clients reçoivent une réponse NXDOMAIN ou 0.0.0.0 selon les réglages du blocage. Pour l'autoriser, ajoutez-le à la liste blanche (Blocage › Liste blanche).",
          )}
        </p>
      )}
      {src === "safesearch" && (
        <p className="text-xs text-muted-foreground">
          {t("Le module Blocage impose la recherche sécurisée : ce nom mène au serveur filtré du moteur de recherche (Blocage › Services).")}
        </p>
      )}
      {src === "stale" && (
        <p className="text-xs text-muted-foreground">
          {t("Les redirecteurs ne répondent pas : réponse gardée en cache, dont la durée de vie est dépassée.")}
        </p>
      )}
      {src === "refused" && (
        <p className="text-xs text-muted-foreground">
          {t("Nom externe refusé : ce réseau n'est pas autorisé à utiliser les redirecteurs (Paramètres › DNS).")}
        </p>
      )}
      {answers.length > 0 ? (
        <pre className="overflow-x-auto rounded-md bg-muted/60 p-3 font-mono text-xs leading-relaxed">
          {answers.join("\n")}
        </pre>
      ) : (
        <p className="text-sm text-muted-foreground">{t("Aucune réponse.")}</p>
      )}
      {authority.length > 0 && (
        <div className="space-y-1">
          <p className="text-xs font-medium text-muted-foreground">{t("Autorité")}</p>
          <pre className="overflow-x-auto rounded-md bg-muted/40 p-3 font-mono text-xs leading-relaxed text-muted-foreground">
            {authority.join("\n")}
          </pre>
        </div>
      )}
    </div>
  )
}

export default function LookupPanel({ initialName = "" }: { initialName?: string }) {
  const [name, setName] = React.useState(initialName)
  const [type, setType] = React.useState<LookupType>("A")
  const [client, setClient] = React.useState("")

  const lookup = useMutation({
    mutationFn: (v: { name: string; type: string; client?: string }) => api.post("/dns/lookup", { body: v }),
    meta: { silent: true },
  })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    let n = name.trim()
    if (!n) return
    let asked: string = type
    // Typing an IP means "who is this address": ask for the PTR record (the chosen type stays for the next name).
    if (isIP(n)) {
      const rev = reverseName(n)
      if (rev) {
        n = rev
        asked = "PTR"
      }
    }
    lookup.mutate({ name: n, type: asked, client: client.trim() || undefined })
  }

  return (
    <div className="space-y-4">
      <form onSubmit={submit} className="space-y-3">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
          <div className="flex-1 space-y-2">
            <Label htmlFor="lookup-name">{t("Nom")}</Label>
            <Input
              id="lookup-name"
              autoFocus
              autoCapitalize="none"
              spellCheck={false}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t("ex. : nas.maison.lan ou 192.168.1.10")}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="lookup-type">{t("Type")}</Label>
            <Select value={type} onValueChange={(v) => setType(v as LookupType)}>
              <SelectTrigger id="lookup-type" className="w-full sm:w-28">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {lookupTypes.map((t) => (
                  <SelectItem key={t} value={t}>
                    {t}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <Button type="submit" disabled={lookup.isPending || !name.trim()}>
            {lookup.isPending ? <Loader2 className="animate-spin" /> : <Search />}
            {t("Résoudre")}
          </Button>
        </div>
        <Field
          label={t("Vu depuis l'IP (facultatif)")}
          htmlFor="lookup-client"
          help={t("Réponse que recevrait ce client : sa vue, ses droits et son blocage. Vide = le serveur lui-même.")}
          error={fieldError(lookup.error, "client")}
        >
          <Input
            id="lookup-client"
            className="font-mono sm:max-w-xs"
            autoCapitalize="none"
            spellCheck={false}
            value={client}
            onChange={(e) => setClient(e.target.value)}
            placeholder="10.8.0.2"
          />
        </Field>
      </form>
      {lookup.isError && !fieldError(lookup.error, "client") && <p className="text-sm text-destructive">{errorMessage(lookup.error)}</p>}
      {lookup.data && <LookupResultView result={lookup.data} />}
    </div>
  )
}
