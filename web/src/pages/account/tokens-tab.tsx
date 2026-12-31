import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { KeyRound, KeySquare, Loader2, Plus } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { ApiToken } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { EmptyState } from "@/components/empty-state"
import { LoadError } from "@/components/form-field"
import { SecretOnceDialog } from "@/components/secret-once-dialog"
import { BlockSpinner } from "@/components/spinner"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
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
import { useZoneNames, ZonePicker } from "@/components/zone-picker"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { localDay } from "@/lib/csv"
import { fieldError, formError } from "@/lib/errors"
import { formatDate, formatRelative } from "@/lib/format"
import { t, tr } from "@/lib/i18n"
import { LAST_DAY } from "@/lib/logs"

const scopeLabel = { read: t("Lecture"), write: t("Lecture et écriture") } as const

export function TokensTab() {
  const qc = useQueryClient()
  const list = useQuery({ queryKey: qk.tokens, queryFn: () => api.get("/me/tokens") })
  const [creating, setCreating] = React.useState(false)
  const [secret, setSecret] = React.useState<string | null>(null)
  const [revoking, setRevoking] = React.useState<ApiToken | null>(null)

  const revoke = useMutation({
    mutationFn: (id: string) => api.delete("/me/tokens/{id}", { params: { id } }),
    onSuccess: () => {
      toast.success(t("Jeton révoqué."))
      void qc.invalidateQueries({ queryKey: qk.tokens })
    },
  })

  const items = list.data?.items ?? []
  const zoneNames = useZoneNames()
  const expired = (tok: ApiToken) => !!tok.expiresAt && new Date(tok.expiresAt).getTime() < Date.now()

  return (
    <Card>
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1.5">
          <CardTitle icon={KeyRound}>{t("Jetons d'API")}</CardTitle>
          <CardDescription>
            {tr(
              <>
                Pour les scripts : en-tête <code className="font-mono text-xs">Authorization: Bearer lz_…</code>. Le droit
                réel est le plus faible entre le jeton et votre rôle.
              </>,
              <>
                For scripts: <code className="font-mono text-xs">Authorization: Bearer lz_…</code> header. The real access is
                the lower of the token's and your role's.
              </>,
            )}
          </CardDescription>
        </div>
        <Button onClick={() => setCreating(true)}>
          <Plus /> {t("Créer un jeton")}
        </Button>
      </CardHeader>
      <CardContent>
        {list.isPending ? (
          <BlockSpinner />
        ) : list.isLoadingError ? (
          <LoadError error={list.error} onRetry={() => void list.refetch()} retrying={list.isFetching} />
        ) : items.length === 0 ? (
          <EmptyState icon={KeySquare} title={t("Aucun jeton")} description={t("Créez un jeton pour utiliser l'API depuis un script.")} />
        ) : (
          <div className="rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{t("Nom")}</TableHead>
                  <TableHead className="hidden md:table-cell">{t("Préfixe")}</TableHead>
                  <TableHead className="hidden sm:table-cell">{t("Droits")}</TableHead>
                  <TableHead className="hidden lg:table-cell">{t("Créé le")}</TableHead>
                  <TableHead className="hidden md:table-cell">{t("Expire le")}</TableHead>
                  <TableHead className="hidden lg:table-cell">{t("Dernière utilisation")}</TableHead>
                  <TableHead>
                    <span className="sr-only">{t("Actions")}</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((tok) => (
                  <TableRow key={tok.id}>
                    <TableCell className="font-medium">
                      {tok.name}
                      {/* Small screens: the hidden columns that matter, under the name. */}
                      <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs font-normal text-muted-foreground md:hidden">
                        <span className="sm:hidden">{tok.scope ? scopeLabel[tok.scope] : "—"}</span>
                        <span className="sm:hidden" aria-hidden>
                          ·
                        </span>
                        <span>{t("Expire : {d}", { d: tok.expiresAt ? formatDate(tok.expiresAt) : t("jamais") })}</span>
                        {expired(tok) && <Badge variant="destructive">{t("Expiré")}</Badge>}
                      </div>
                    </TableCell>
                    <TableCell className="hidden font-mono text-xs md:table-cell">lz_{tok.prefix}_…</TableCell>
                    <TableCell className="hidden sm:table-cell">
                      <Badge variant={tok.scope === "write" ? "default" : "secondary"}>{tok.scope ? scopeLabel[tok.scope] : "—"}</Badge>
                      {tok.zones && (
                        <div className="mt-1 text-xs text-muted-foreground" title={zoneNames(tok.zones).join(", ")}>
                          {t("Zones :")} <span className="font-mono">{zoneNames(tok.zones).join(", ")}</span>
                        </div>
                      )}
                      <TokenLimits token={tok} />
                    </TableCell>
                    <TableCell className="hidden lg:table-cell">{formatDate(tok.createdAt)}</TableCell>
                    <TableCell className="hidden md:table-cell">
                      {tok.expiresAt ? formatDate(tok.expiresAt) : t("Jamais")}
                      {expired(tok) && (
                        <Badge variant="destructive" className="ml-2">
                          {t("Expiré")}
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell className="hidden lg:table-cell">{formatRelative(tok.lastUsedAt)}</TableCell>
                    <TableCell className="text-right">
                      <Button variant="outline" size="sm" onClick={() => setRevoking(tok)}>
                        {t("Révoquer")}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
      <CreateTokenDialog
        open={creating}
        onOpenChange={setCreating}
        onCreated={(token) => {
          setCreating(false)
          setSecret(token)
          void qc.invalidateQueries({ queryKey: qk.tokens })
        }}
      />
      <SecretOnceDialog
        title={t("Jeton créé")}
        description={t("Utilisez-le dans l'en-tête Authorization: Bearer de vos scripts.")}
        secret={secret}
        onClose={() => setSecret(null)}
      />
      <ConfirmDialog
        open={!!revoking}
        onOpenChange={(o) => !o && setRevoking(null)}
        title={t("Révoquer ce jeton ?")}
        description={t("Les scripts qui utilisent « {name} » ne pourront plus accéder à l'API.", { name: revoking?.name ?? "" })}
        confirmLabel={t("Révoquer")}
        destructive
        onConfirm={() => revoking?.id && revoke.mutateAsync(revoking.id)}
      />
    </Card>
  )
}

/** What a token is limited to, besides its zones. */
export function TokenLimits({ token }: { token: ApiToken }) {
  const parts = [
    [t("Depuis :"), token.networks],
    [t("Noms :"), token.names],
    [t("Types :"), token.types],
  ] as const
  return parts.map(([label, list]) =>
    list?.length ? (
      <div key={label} className="mt-1 text-xs text-muted-foreground">
        {label} <span className="font-mono">{list.join(", ")}</span>
      </div>
    ) : null,
  )
}

const words = (v: string) => v.split(/[\s,;]+/).filter(Boolean)

function CreateTokenDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  onCreated: (token: string) => void
}) {
  const [name, setName] = React.useState("")
  const [scope, setScope] = React.useState<"read" | "write">("read")
  const [expires, setExpires] = React.useState("")
  const [limited, setLimited] = React.useState(false)
  const [zones, setZones] = React.useState<string[]>([])
  const [networks, setNetworks] = React.useState("")
  const [names, setNames] = React.useState("")
  const [types, setTypes] = React.useState("")

  const create = useMutation({
    mutationFn: () =>
      api.post("/me/tokens", {
        body: {
          name: name.trim(),
          scope,
          // End of the chosen day, local time.
          expiresAt: expires ? new Date(`${expires}T23:59:59`).toISOString() : null,
          zones: limited ? zones : null,
          networks: words(networks),
          names: limited && scope === "write" ? words(names) : [],
          types: limited && scope === "write" ? words(types) : [],
        },
      }),
    meta: { silent: true },
    onSuccess: (r) => onCreated(r.token ?? ""),
  })

  // Fresh form on every opening (no error left from the previous attempt).
  const resetCreate = create.reset
  React.useEffect(() => {
    if (open) {
      setName("")
      setScope("read")
      setExpires("")
      setLimited(false)
      setZones([])
      setNetworks("")
      setNames("")
      setTypes("")
      resetCreate()
    }
  }, [open, resetCreate])

  const now = new Date()
  const tomorrow = localDay(new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1))

  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: [name, scope, expires, limited, zones, networks, names, types] })
  return (
    <Dialog open={open} onOpenChange={requestOpenChange}>
      <DialogContent className="sm:max-w-md">
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (name.trim()) create.mutate()
          }}
        >
          <DialogHeader>
            <DialogTitle>{t("Créer un jeton d'API")}</DialogTitle>
            <DialogDescription>{t("Le jeton ne sera affiché qu'une seule fois.")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Label htmlFor="token-name">{t("Nom")}</Label>
            <Input
              id="token-name"
              value={name}
              maxLength={64}
              autoFocus
              placeholder={t("Ex. : sauvegarde nocturne")}
              onChange={(e) => setName(e.target.value)}
            />
            {fieldError(create.error, "name") && <p className="text-sm text-destructive">{fieldError(create.error, "name")}</p>}
          </div>
          <div className="space-y-2">
            <Label htmlFor="token-scope">{t("Droits")}</Label>
            <Select value={scope} onValueChange={(v) => setScope(v as "read" | "write")}>
              <SelectTrigger id="token-scope" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="read">{t("Lecture")}</SelectItem>
                <SelectItem value="write">{t("Lecture et écriture")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-2">
            <Label htmlFor="token-expires">{t("Date d'expiration (facultatif)")}</Label>
            <Input id="token-expires" type="date" min={tomorrow} max={LAST_DAY} value={expires} onChange={(e) => setExpires(e.target.value)} />
            <p className="text-xs text-muted-foreground">{t("Laissez vide pour un jeton sans expiration.")}</p>
          </div>
          <div className="space-y-2">
            <Label htmlFor="token-networks">{t("Adresses autorisées (facultatif)")}</Label>
            <Input
              id="token-networks"
              className="font-mono text-sm"
              spellCheck={false}
              placeholder="192.168.1.20, 10.0.5.0/24"
              value={networks}
              onChange={(e) => setNetworks(e.target.value)}
            />
            {fieldError(create.error, "networks") ? (
              <p className="text-sm text-destructive">{fieldError(create.error, "networks")}</p>
            ) : (
              <p className="text-xs text-muted-foreground">{t("IP ou réseaux d'où le jeton peut servir. Vide : partout.")}</p>
            )}
          </div>
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <Switch id="token-limited" checked={limited} onCheckedChange={setLimited} />
              <Label htmlFor="token-limited">{t("Limiter à certaines zones DNS")}</Label>
            </div>
            <p className="text-xs text-muted-foreground">
              {t("Le jeton ne pourra que lire et modifier les enregistrements de ces zones (ex. : cert-manager, external-dns). Tout le reste lui sera refusé.")}
            </p>
            {limited && <ZonePicker id="token-zones" value={zones} onChange={setZones} invalid={!!fieldError(create.error, "zones")} />}
            {fieldError(create.error, "zones") && <p className="text-sm text-destructive">{fieldError(create.error, "zones")}</p>}
          </div>
          {limited && scope === "write" && (
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="token-names">{t("Noms modifiables")}</Label>
                <Input id="token-names" className="font-mono text-sm" spellCheck={false} placeholder="_acme-challenge*" value={names} onChange={(e) => setNames(e.target.value)} />
                {fieldError(create.error, "names") && <p className="text-sm text-destructive">{fieldError(create.error, "names")}</p>}
              </div>
              <div className="space-y-2">
                <Label htmlFor="token-types">{t("Types modifiables")}</Label>
                <Input id="token-types" className="font-mono text-sm" spellCheck={false} placeholder="TXT" value={types} onChange={(e) => setTypes(e.target.value)} />
                {fieldError(create.error, "types") && <p className="text-sm text-destructive">{fieldError(create.error, "types")}</p>}
              </div>
              <p className="text-xs text-muted-foreground sm:col-span-2">
                {t("Séparés par des virgules, * remplace n'importe quels caractères. Vide : tous.")}
              </p>
            </div>
          )}
          {formError(create.error, ["name", "zones", "networks", "names", "types"]) && (
            <p className="text-sm text-destructive">{formError(create.error, ["name", "zones", "networks", "names", "types"])}</p>
          )}
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => requestOpenChange(false)}>
              {t("Annuler")}
            </Button>
            <Button type="submit" disabled={!name.trim() || (limited && zones.length === 0) || create.isPending}>
              {create.isPending && <Loader2 className="animate-spin" />}
              {t("Créer")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
