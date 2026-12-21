import * as React from "react"
import { CheckCircle2, XCircle } from "lucide-react"
import { Link, Navigate, useSearchParams } from "react-router"
import { AuthShell } from "@/components/auth-shell"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { t } from "@/lib/i18n"
import { safeNext } from "@/lib/safe-next"
import { sendSsoDone, ssoMessage } from "@/lib/sso"

/**
 * End of a step-up at the identity provider. In its own window: tells the page
 * that waits, and closes. In the page itself (window blocked): goes back.
 */
export default function SsoDonePage() {
  const [params] = useSearchParams()
  const code = params.get("sso") ?? ""
  const back = params.get("next")
  const ok = code === "ok"
  React.useEffect(() => {
    if (back) return
    sendSsoDone(code)
    // On error too: the waiting page shows the reason.
    window.close()
  }, [code, back])

  if (back && ok) return <Navigate to={safeNext(back)} replace />
  return (
    <AuthShell>
      <Card>
        <CardContent className="space-y-4 text-center" role="status">
          {ok ? <CheckCircle2 className="mx-auto size-8 text-success" /> : <XCircle className="mx-auto size-8 text-destructive" />}
          <p className="text-sm">{ok ? t("Identité confirmée. Vous pouvez fermer cette fenêtre.") : ssoMessage(code)}</p>
          {back && (
            <Button asChild variant="outline">
              <Link to={safeNext(back)}>{t("Revenir")}</Link>
            </Button>
          )}
        </CardContent>
      </Card>
    </AuthShell>
  )
}
