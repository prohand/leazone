import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ExternalLink, Loader2, RefreshCw } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk, updateQuery } from "@/api/queries"
import type { GeneralSettings } from "@/api/types"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Switch } from "@/components/ui/switch"
import { formatRelative } from "@/lib/format"

/** New release check: installed and latest version, daily check on or off. */
export function UpdateCard({ settings }: { settings: GeneralSettings }) {
  const qc = useQueryClient()
  const state = useQuery(updateQuery)
  const toggle = useMutation({
    mutationFn: (updateCheck: boolean) => api.put("/settings/general", { body: { updateCheck } }),
    onSuccess: (s) => {
      qc.setQueryData(qk.generalSettings, s)
      void qc.invalidateQueries({ queryKey: qk.update })
      toast.success(s.updateCheck ? "Vérification des mises à jour activée." : "Vérification des mises à jour désactivée.")
    },
  })
  const check = useMutation({
    mutationFn: () => api.post("/system/update/check"),
    onSuccess: (s) => {
      qc.setQueryData(qk.update, s)
      if (s.error) toast.error(s.error)
      else if (s.available) toast.info(`Leazone ${s.latest} est disponible.`)
      else toast.success("Leazone est à jour.")
    },
  })
  const s = state.data
  return (
    <Card data-testid="update-card">
      <CardHeader>
        <CardTitle>Mises à jour</CardTitle>
        <CardDescription>
          Une fois par jour, Leazone regarde sur GitHub si une nouvelle version est publiée. Rien n'est installé : vous mettez à jour l'image comme
          d'habitude.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[auto_1fr]">
          <dt className="text-muted-foreground">Version installée</dt>
          <dd className="font-mono">{s?.current ?? "—"}</dd>
          <dt className="text-muted-foreground">Dernière version</dt>
          <dd className="flex flex-wrap items-center gap-2">
            <span className="font-mono">{s?.latest || "—"}</span>
            {s?.available && <Badge className="bg-brand/15 text-brand">Nouvelle version</Badge>}
            {s?.latest && !s.available && !s.error && <span className="text-muted-foreground">à jour</span>}
            {s?.url && (
              <a href={s.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-brand hover:underline">
                Notes de version <ExternalLink className="size-3.5" />
              </a>
            )}
          </dd>
          <dt className="text-muted-foreground">Dernière vérification</dt>
          <dd>
            {s?.checkedAt ? formatRelative(s.checkedAt) : "jamais"}
            {s?.error && <span className="block text-destructive">{s.error}</span>}
          </dd>
        </dl>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="flex items-center gap-3">
            <Switch checked={settings.updateCheck} disabled={toggle.isPending} onCheckedChange={(v) => toggle.mutate(v)} />
            <span className="text-sm font-medium">Vérifier chaque jour</span>
          </label>
          <Button variant="outline" size="sm" disabled={!settings.updateCheck || check.isPending} onClick={() => check.mutate()}>
            {check.isPending ? <Loader2 className="animate-spin" /> : <RefreshCw />}
            Vérifier maintenant
          </Button>
        </div>
      </CardContent>
    </Card>
  )
}
