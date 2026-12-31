import * as React from "react"
import { useMutation, useQuery } from "@tanstack/react-query"
import { Loader2, Lock, UserRound } from "lucide-react"
import { toast } from "sonner"
import { api, isApiError } from "@/api/client"
import { meQuery } from "@/api/queries"
import { LoadError } from "@/components/form-field"
import { RoleBadge } from "@/components/role-badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Skeleton } from "@/components/ui/skeleton"
import { errorMessage, fieldError } from "@/lib/errors"
import { formatDate } from "@/lib/format"
import { t } from "@/lib/i18n"
import { SsoLinkCard } from "./sso-link-card"

export function ProfileTab() {
  const me = useQuery(meQuery)
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle icon={UserRound}>{t("Profil")}</CardTitle>
          <CardDescription>{t("Informations de votre compte.")}</CardDescription>
        </CardHeader>
        <CardContent>
          {me.isPending ? (
            <Skeleton className="h-20 w-full" />
          ) : me.isLoadingError ? (
            <LoadError error={me.error} onRetry={() => void me.refetch()} retrying={me.isFetching} />
          ) : (
            <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-3 text-sm">
              <dt className="text-muted-foreground">{t("Identifiant")}</dt>
              <dd className="font-medium">{me.data?.username}</dd>
              <dt className="text-muted-foreground">{t("Rôle")}</dt>
              <dd>{me.data?.role && <RoleBadge role={me.data.role} />}</dd>
              <dt className="text-muted-foreground">{t("Créé le")}</dt>
              <dd>{formatDate(me.data?.createdAt)}</dd>
              {me.data?.hasPassword === false && (
                <>
                  <dt className="text-muted-foreground">{t("Mot de passe")}</dt>
                  <dd>{t("Aucun : vous vous connectez avec le fournisseur d'identité.")}</dd>
                </>
              )}
            </dl>
          )}
        </CardContent>
      </Card>
      <SsoLinkCard />
      {me.data?.hasPassword !== false && <PasswordCard />}
    </div>
  )
}

function PasswordCard() {
  const [current, setCurrent] = React.useState("")
  const [next, setNext] = React.useState("")
  const [confirm, setConfirm] = React.useState("")
  const [error, setError] = React.useState<string | null>(null)

  const change = useMutation({
    mutationFn: () => api.post("/me/password", { body: { currentPassword: current, newPassword: next } }),
    meta: { silent: true },
    onSuccess: () => {
      toast.success(t("Mot de passe modifié."))
      setCurrent("")
      setNext("")
      setConfirm("")
    },
    onError: (e) => {
      if (isApiError(e) && e.status === 401) setError(t("Mot de passe actuel incorrect."))
      else setError(fieldError(e, "newPassword") ?? fieldError(e, "currentPassword") ?? errorMessage(e))
    },
  })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    if (next.length < 12) return setError(t("Le nouveau mot de passe doit faire au moins 12 caractères."))
    if (next !== confirm) return setError(t("Les deux mots de passe ne sont pas identiques."))
    change.mutate()
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle icon={Lock}>{t("Changer le mot de passe")}</CardTitle>
        <CardDescription>{t("Au moins 12 caractères. Une phrase facile à retenir est une bonne idée.")}</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={submit} className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="pw-current">{t("Mot de passe actuel")}</Label>
            <Input id="pw-current" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
          </div>
          <div className="space-y-2">
            <Label htmlFor="pw-new">{t("Nouveau mot de passe")}</Label>
            <Input id="pw-new" type="password" autoComplete="new-password" required minLength={12} value={next} onChange={(e) => setNext(e.target.value)} />
          </div>
          <div className="space-y-2">
            <Label htmlFor="pw-confirm">{t("Confirmer le nouveau mot de passe")}</Label>
            <Input id="pw-confirm" type="password" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} />
          </div>
          {error && <p className="text-sm text-destructive">{error}</p>}
          <Button type="submit" disabled={change.isPending}>
            {change.isPending && <Loader2 className="animate-spin" />}
            {t("Enregistrer")}
          </Button>
        </form>
      </CardContent>
    </Card>
  )
}
