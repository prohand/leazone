import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Link2, Loader2, Unlink } from "lucide-react"
import { useSearchParams } from "react-router"
import { toast } from "sonner"
import { api } from "@/api/client"
import { meQuery, qk, systemInfoQuery } from "@/api/queries"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { formatDate } from "@/lib/format"
import { t } from "@/lib/i18n"
import { ssoMessage } from "@/lib/sso"
import { serverText } from "@/lib/server-text"

/** Links the account to the one of the identity provider. Hidden when single sign-on is off and nothing is linked. */
export function SsoLinkCard() {
  const qc = useQueryClient()
  const me = useQuery(meQuery)
  const info = useQuery(systemInfoQuery)
  const [params, setParams] = useSearchParams()
  // Back from the provider (?sso=<code>): shown once, then out of the address.
  const [result, setResult] = React.useState(params.get("sso"))
  const inAddress = params.has("sso")
  React.useEffect(() => {
    if (inAddress) setParams({}, { replace: true })
  }, [inAddress, setParams])
  const [confirm, setConfirm] = React.useState(false)

  const link = useMutation({
    mutationFn: () => api.post("/me/sso"),
    onSuccess: ({ url }) => window.location.assign(url),
  })
  const unlink = useMutation({
    mutationFn: () => api.delete("/me/sso"),
    onSuccess: () => {
      toast.success(t("Compte dissocié."))
      setResult(null)
      void qc.invalidateQueries({ queryKey: qk.me })
      void qc.invalidateQueries({ queryKey: qk.sessions })
    },
  })

  const sso = info.data?.sso
  const linked = me.data?.sso
  if (!me.data || (!sso && !linked && !result)) return null
  const name = sso?.name ?? t("Fournisseur d'identité")

  return (
    <Card data-testid="sso-link">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          {t("Connexion avec {name}", { name })}
          {linked ? (
            <Badge variant="outline" className="border-success/40 text-success">
              {t("Lié")}
            </Badge>
          ) : (
            <Badge variant="outline">{t("Non lié")}</Badge>
          )}
        </CardTitle>
        <CardDescription>
          {linked
            ? t("Vous pouvez vous connecter avec cette identité.")
            : t("Liez votre compte pour vous connecter sans saisir le mot de passe de Leazone.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {result && (
          <Alert variant={result === "ok" ? "default" : "destructive"}>
            <AlertDescription>{result === "ok" ? t("Votre compte est lié.") : ssoMessage(result)}</AlertDescription>
          </Alert>
        )}
        {linked ? (
          <>
            <p className="text-sm break-words">
              {t("Identité : {label}, liée le {date}.", { label: linked.label, date: formatDate(linked.linkedAt) })}
            </p>
            <Button variant="outline" onClick={() => setConfirm(true)}>
              <Unlink /> {t("Dissocier")}
            </Button>
          </>
        ) : (
          sso && (
            <>
              <Button
                variant="outline"
                onClick={() => link.mutate()}
                disabled={!sso.available || link.isPending || link.isSuccess}
              >
                {link.isPending || link.isSuccess ? <Loader2 className="animate-spin" /> : <Link2 />}
                {t("Lier mon compte")}
              </Button>
              {!sso.available && <p className="text-xs break-words text-muted-foreground">{serverText(sso.unavailableReason)}</p>}
            </>
          )
        )}
      </CardContent>
      <ConfirmDialog
        open={confirm}
        onOpenChange={setConfirm}
        title={t("Dissocier votre compte ?")}
        description={t("Vous ne pourrez plus vous connecter avec {name}. Vos autres sessions ouvertes de cette façon seront fermées.", { name })}
        confirmLabel={t("Dissocier")}
        destructive
        onConfirm={() => unlink.mutateAsync()}
      />
    </Card>
  )
}
