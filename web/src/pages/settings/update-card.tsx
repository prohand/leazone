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
import { t } from "@/lib/i18n"
import { serverText } from "@/lib/server-text"

/** New release check: installed and latest version, daily check on or off. */
export function UpdateCard({ settings }: { settings: GeneralSettings }) {
  const qc = useQueryClient()
  const state = useQuery(updateQuery)
  const toggle = useMutation({
    mutationFn: (updateCheck: boolean) => api.put("/settings/general", { body: { updateCheck } }),
    onSuccess: (s) => {
      qc.setQueryData(qk.generalSettings, s)
      void qc.invalidateQueries({ queryKey: qk.update })
      toast.success(s.updateCheck ? t("Vérification des mises à jour activée.") : t("Vérification des mises à jour désactivée."))
    },
  })
  const check = useMutation({
    mutationFn: () => api.post("/system/update/check"),
    onSuccess: (s) => {
      qc.setQueryData(qk.update, s)
      if (s.error) toast.error(serverText(s.error))
      else if (s.available) toast.info(t("Leazone {v} est disponible.", { v: s.latest ?? "" }))
      else toast.success(t("Leazone est à jour."))
    },
  })
  const s = state.data
  return (
    <Card data-testid="update-card">
      <CardHeader>
        <CardTitle icon={RefreshCw}>{t("Mises à jour")}</CardTitle>
        <CardDescription>
          {t("Une fois par jour, Leazone regarde sur GitHub si une nouvelle version est publiée. Rien n'est installé : vous mettez à jour l'image comme d'habitude.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[auto_1fr]">
          <dt className="text-muted-foreground">{t("Version installée")}</dt>
          <dd className="font-mono">{s?.current ?? "—"}</dd>
          <dt className="text-muted-foreground">{t("Dernière version")}</dt>
          <dd className="flex flex-wrap items-center gap-2">
            <span className="font-mono">{s?.latest || "—"}</span>
            {s?.available && <Badge className="bg-brand/15 text-brand">{t("Nouvelle version")}</Badge>}
            {s?.latest && !s.available && !s.error && <span className="text-muted-foreground">{t("à jour")}</span>}
            {s?.url && (
              <a href={s.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-brand hover:underline">
                {t("Notes de version")} <ExternalLink className="size-3.5" />
              </a>
            )}
          </dd>
          <dt className="text-muted-foreground">{t("Dernière vérification")}</dt>
          <dd>
            {s?.checkedAt ? formatRelative(s.checkedAt) : t("jamais")}
            {s?.error && <span className="block text-destructive">{serverText(s.error)}</span>}
          </dd>
        </dl>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="flex items-center gap-3">
            <Switch checked={settings.updateCheck} disabled={toggle.isPending} onCheckedChange={(v) => toggle.mutate(v)} />
            <span className="text-sm font-medium">{t("Vérifier chaque jour")}</span>
          </label>
          <Button variant="outline" size="sm" disabled={!settings.updateCheck || check.isPending} onClick={() => check.mutate()}>
            {check.isPending ? <Loader2 className="animate-spin" /> : <RefreshCw />}
            {t("Vérifier maintenant")}
          </Button>
        </div>
      </CardContent>
    </Card>
  )
}
