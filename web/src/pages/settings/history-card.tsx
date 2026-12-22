import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { History, Loader2 } from "lucide-react"
import { Link } from "react-router"
import { toast } from "sonner"
import { api } from "@/api/client"
import { logSettingsQuery, qk } from "@/api/queries"
import { Field, FormError, LoadError } from "@/components/form-field"
import { WriteGuard } from "@/components/read-only"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Skeleton } from "@/components/ui/skeleton"
import { useUnsavedChanges } from "@/components/unsaved-changes"
import { fieldError, formError } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { useSyncedForm } from "@/lib/synced-form"

/** How long the configuration history is kept (saved with the log settings). */
export function HistoryCard() {
  const qc = useQueryClient()
  const settings = useQuery(logSettingsQuery)
  const saved = settings.data && { days: String(settings.data.historyDays ?? 90) }
  const [form, setForm] = useSyncedForm(saved)
  const [local, setLocal] = React.useState<string>()
  const dirty = !!form && !!saved && form.days !== saved.days
  useUnsavedChanges(dirty)

  const save = useMutation({
    // The API replaces all the log settings: start from what is stored now.
    mutationFn: async (historyDays: number) => api.put("/logs/settings", { body: { ...(await api.get("/logs/settings")), historyDays } }),
    meta: { silent: true },
    onSuccess: (s) => {
      qc.setQueryData(qk.logSettings, s)
      setForm({ days: String(s.historyDays ?? 90) })
      toast.success(t("Durée de l'historique enregistrée."))
    },
  })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const n = Number(form?.days)
    if (!/^\d+$/.test(form?.days.trim() ?? "") || n < 1 || n > 365) return setLocal(t("Entre 1 et 365 jours."))
    save.mutate(n)
  }

  return (
    <Card data-testid="history-card">
      <form onSubmit={submit} noValidate className="contents">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <History className="size-5 text-muted-foreground" /> {t("Historique des modifications")}
          </CardTitle>
          <CardDescription>
            {t("Chaque modification de la configuration est gardée pour pouvoir l'annuler. L'historique n'est pas dans les sauvegardes.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {settings.isLoadingError ? (
            <LoadError error={settings.error} onRetry={() => void settings.refetch()} retrying={settings.isFetching} />
          ) : !form ? (
            <Skeleton className="h-16 w-full" />
          ) : (
            <Field
              label={t("Conserver l'historique (jours)")}
              htmlFor="history-days"
              help={t("De 1 à 365. Les 5 000 dernières modifications au plus sont gardées.")}
              error={local ?? fieldError(save.error, "historyDays")}
              className="sm:max-w-xs"
            >
              <Input
                id="history-days"
                type="number"
                inputMode="numeric"
                min={1}
                max={365}
                value={form.days}
                onChange={(e) => {
                  setForm({ days: e.target.value })
                  setLocal(undefined)
                  if (save.isError) save.reset()
                }}
              />
            </Field>
          )}
          <FormError message={formError(save.error, ["historyDays"])} />
        </CardContent>
        <CardFooter className="flex-wrap justify-end gap-2">
          <Button variant="ghost" asChild>
            <Link to="/history">{t("Voir l'historique")}</Link>
          </Button>
          <WriteGuard>
            <Button type="submit" disabled={!dirty || save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {t("Enregistrer")}
            </Button>
          </WriteGuard>
        </CardFooter>
      </form>
    </Card>
  )
}
