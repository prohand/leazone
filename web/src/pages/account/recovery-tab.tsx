import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { LifeBuoy, RefreshCw, TriangleAlert } from "lucide-react"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { LoadError } from "@/components/form-field"
import { RecoveryCodesDialog } from "@/components/recovery-codes-dialog"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { t, tr } from "@/lib/i18n"

export function RecoveryTab() {
  const qc = useQueryClient()
  const status = useQuery({ queryKey: qk.recovery, queryFn: () => api.get("/me/recovery-codes") })
  const [confirm, setConfirm] = React.useState(false)
  const [codes, setCodes] = React.useState<string[] | null>(null)

  const regenerate = useMutation({
    mutationFn: () => api.post("/me/recovery-codes"),
    onSuccess: (r) => {
      setCodes(r.codes ?? [])
      void qc.invalidateQueries({ queryKey: qk.recovery })
      void qc.invalidateQueries({ queryKey: qk.me })
    },
  })

  const remaining = status.data?.remaining ?? 0

  return (
    <Card>
      <CardHeader>
        <CardTitle icon={LifeBuoy}>{t("Codes de secours")}</CardTitle>
        <CardDescription>
          {t("À utiliser si vous perdez votre passkey ou votre téléphone. Chaque code ne marche qu'une fois.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {status.isPending ? (
          <Skeleton className="h-10 w-40" />
        ) : status.isLoadingError ? (
          <LoadError error={status.error} onRetry={() => void status.refetch()} retrying={status.isFetching} />
        ) : (
          <div>
            <div className="text-3xl font-semibold tabular-nums">{remaining}</div>
            <p className="text-sm text-muted-foreground">
              {tr(remaining > 1 ? "codes restants sur 10" : "code restant sur 10", remaining === 1 ? "code left out of 10" : "codes left out of 10")}
            </p>
          </div>
        )}
        {status.isSuccess && remaining < 3 && (
          <Alert>
            <TriangleAlert />
            <AlertDescription>{t("Il vous reste peu de codes. Générez-en de nouveaux.")}</AlertDescription>
          </Alert>
        )}
        <Button variant="outline" onClick={() => setConfirm(true)}>
          <RefreshCw /> {t("Générer de nouveaux codes")}
        </Button>
      </CardContent>
      <ConfirmDialog
        open={confirm}
        onOpenChange={setConfirm}
        title={t("Générer de nouveaux codes ?")}
        description={t("Les anciens codes ne marcheront plus.")}
        confirmLabel={t("Générer")}
        onConfirm={() => regenerate.mutateAsync()}
      />
      <RecoveryCodesDialog codes={codes} onDone={() => setCodes(null)} />
    </Card>
  )
}
