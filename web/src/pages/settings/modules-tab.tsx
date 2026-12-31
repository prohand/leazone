import { Link } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ArrowRight, Boxes, Loader2 } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { modulesQuery, qk } from "@/api/queries"
import type { Modules } from "@/api/types"
import { BlockSpinner } from "@/components/spinner"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Label } from "@/components/ui/label"
import { Switch } from "@/components/ui/switch"
import { LoadError } from "@/components/form-field"
import { useClusterView } from "@/hooks/use-cluster"
import { t } from "@/lib/i18n"
import { modulesOf } from "@/lib/modules"

type Key = keyof Required<Modules>

const items: { key: Key; title: string; help: string; note?: string; link?: { to: string; label: string } }[] = [
  {
    key: "blocking",
    title: t("Blocage des publicités et traqueurs"),
    help: t("Leazone refuse de résoudre les domaines de publicité et de pistage, à partir de listes que vous choisissez."),
    link: { to: "/blocking", label: t("Ouvrir le blocage") },
  },
  {
    key: "dnssec",
    title: t("DNSSEC : signature des zones"),
    help: t("Signe vos zones pour que les résolveurs puissent vérifier que les réponses viennent bien de vous."),
    link: { to: "/dnssec", label: t("Ouvrir DNSSEC") },
  },
  {
    key: "dnssecValidation",
    title: t("DNSSEC : validation des réponses des redirecteurs"),
    help: t("Vérifie les signatures des réponses venues d'Internet."),
    note: t("Les réponses falsifiées sont refusées (SERVFAIL)."),
  },
]

/** Optional modules: each switch is saved at once (admin, step-up). */
export function ModulesTab() {
  const qc = useQueryClient()
  const q = useQuery(modulesQuery)
  const cluster = useClusterView()
  const both = !!cluster.data?.enabled

  const save = useMutation({
    // PUT replaces the three modules: start from a fresh GET, not from the
    // cache (stale, or empty after a failed load), and change only this one.
    mutationFn: async ({ key, on }: { key: Key; on: boolean }) => {
      const fresh = await api.get("/settings/modules")
      const body: Modules = { ...modulesOf(fresh), [key]: on }
      return (await api.put("/settings/modules", { body })) ?? body
    },
    onSuccess: (m) => {
      qc.setQueryData(qk.modules, m)
      // Pages of the module (and the dashboard card) read fresh data.
      void qc.invalidateQueries({ queryKey: qk.blocking })
      void qc.invalidateQueries({ queryKey: qk.dnssec })
    },
  })

  if (q.isPending) return <BlockSpinner />
  const current = modulesOf(q.data)
  // Unknown state (load failed): a switch would show and send wrong values.
  const unknown = !q.data || q.isError

  const toggle = (key: Key, on: boolean) => {
    save.mutate(
      { key, on },
      {
        onSuccess: () =>
          toast.success(
            on
              ? both
                ? t("Activé sans redémarrage, appliqué sur les deux nœuds.")
                : t("Activé sans redémarrage.")
              : both
                ? t("Désactivé sans redémarrage, appliqué sur les deux nœuds.")
                : t("Désactivé sans redémarrage."),
          ),
      },
    )
  }

  return (
    <Card data-testid="modules-card">
      <CardHeader>
        <CardTitle icon={Boxes}>{t("Modules")}</CardTitle>
        <CardDescription>
          {t("Fonctions facultatives. Elles s'activent et se désactivent sans redémarrer le serveur.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-1">
        {q.isError && <LoadError className="mb-3" error={q.error} onRetry={() => void q.refetch()} retrying={q.isFetching} />}
        <ul className="divide-y rounded-lg border">
          {items.map((it) => {
            const on = current[it.key]
            const busy = save.isPending && save.variables?.key === it.key
            const id = `module-${it.key}`
            return (
              <li key={it.key} className="flex items-start gap-4 px-4 py-4">
                <div className="min-w-0 flex-1 space-y-1">
                  <Label htmlFor={id} className="text-sm font-medium">
                    {it.title}
                  </Label>
                  <p className="text-sm text-muted-foreground">
                    {it.help}
                    {it.note && <> {it.note}</>}
                  </p>
                  {on && it.link && (
                    <Link to={it.link.to} className="inline-flex items-center gap-1 text-sm text-brand hover:underline">
                      {it.link.label} <ArrowRight className="size-3.5" />
                    </Link>
                  )}
                </div>
                <div className="flex items-center gap-2 pt-0.5">
                  {busy && <Loader2 className="size-4 animate-spin text-muted-foreground" />}
                  <Switch id={id} checked={on} disabled={save.isPending || unknown} onCheckedChange={(v) => toggle(it.key, v)} />
                </div>
              </li>
            )
          })}
        </ul>
      </CardContent>
    </Card>
  )
}
