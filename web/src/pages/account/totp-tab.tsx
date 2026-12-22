import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Smartphone } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { MfaEnrollResult } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { LoadError } from "@/components/form-field"
import { RecoveryCodesDialog } from "@/components/recovery-codes-dialog"
import { BlockSpinner } from "@/components/spinner"
import { TotpSetup } from "@/components/totp-setup"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { t } from "@/lib/i18n"

export function TotpTab() {
  const qc = useQueryClient()
  const status = useQuery({ queryKey: qk.totp, queryFn: () => api.get("/me/totp") })
  const [setup, setSetup] = React.useState(false)
  const [confirmOff, setConfirmOff] = React.useState(false)
  const [codes, setCodes] = React.useState<string[] | null>(null)

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: qk.totp })
    void qc.invalidateQueries({ queryKey: qk.me })
  }

  const disable = useMutation({
    mutationFn: () => api.delete("/me/totp"),
    onSuccess: () => {
      toast.success(t("TOTP désactivé."))
      refresh()
    },
  })

  const onEnrolled = (r: MfaEnrollResult) => {
    toast.success(t("TOTP activé."))
    setSetup(false)
    refresh()
    if (r.recoveryCodes?.length) setCodes(r.recoveryCodes)
  }

  const enabled = !!status.data?.enabled

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          {t("Application TOTP")}
          {status.isSuccess &&
            (enabled ? (
              <Badge variant="outline" className="border-success/40 text-success">
                {t("Activé")}
              </Badge>
            ) : (
              <Badge variant="outline">{t("Désactivé")}</Badge>
            ))}
        </CardTitle>
        <CardDescription>
          {t("Un code à 6 chiffres donné par une application (Aegis, Google Authenticator, 1Password…).")}
        </CardDescription>
      </CardHeader>
      <CardContent>
        {status.isPending ? (
          <BlockSpinner />
        ) : status.isLoadingError ? (
          <LoadError error={status.error} onRetry={() => void status.refetch()} retrying={status.isFetching} />
        ) : enabled ? (
          <Button variant="outline" onClick={() => setConfirmOff(true)}>
            {t("Désactiver le TOTP")}
          </Button>
        ) : setup ? (
          <TotpSetup onEnrolled={onEnrolled} onCancel={() => setSetup(false)} />
        ) : (
          <Button onClick={() => setSetup(true)}>
            <Smartphone /> {t("Configurer")}
          </Button>
        )}
      </CardContent>
      <ConfirmDialog
        open={confirmOff}
        onOpenChange={setConfirmOff}
        title={t("Désactiver le TOTP ?")}
        description={t("Vous ne pourrez plus utiliser l'application pour vous connecter. Gardez au moins une autre méthode (passkey).")}
        confirmLabel={t("Désactiver")}
        destructive
        onConfirm={() => disable.mutateAsync()}
      />
      <RecoveryCodesDialog codes={codes} onDone={() => setCodes(null)} />
    </Card>
  )
}
