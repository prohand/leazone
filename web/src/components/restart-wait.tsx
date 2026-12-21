import * as React from "react"
import { ExternalLink, Loader2 } from "lucide-react"
import { Button } from "@/components/ui/button"
import { t } from "@/lib/i18n"

/**
 * Shown while the node restarts to apply new settings. Polls the health
 * endpoint of this address, then reloads the page. When the web interface
 * moves to another address (`nextUrl`), it only shows the link.
 */
export function RestartWait({ nextUrl, message }: { nextUrl?: string; message?: React.ReactNode }) {
  const [slow, setSlow] = React.useState(false)

  React.useEffect(() => {
    if (nextUrl) return
    let stopped = false
    let sawDown = false
    const started = Date.now()
    const tick = async () => {
      if (stopped) return
      try {
        const r = await fetch("/health", { cache: "no-store" })
        // Wait for the old process to stop (or a few seconds) before
        // trusting a successful answer.
        if (r.ok && (sawDown || Date.now() - started > 6000)) {
          window.location.reload()
          return
        }
        if (!r.ok) sawDown = true
      } catch {
        sawDown = true
      }
      if (Date.now() - started > 45000) setSlow(true)
      window.setTimeout(tick, 1500)
    }
    const first = window.setTimeout(tick, 2000)
    return () => {
      stopped = true
      window.clearTimeout(first)
    }
  }, [nextUrl])

  return (
    <div className="flex flex-col items-center gap-4 py-6 text-center" role="status" data-testid="restart-wait">
      <Loader2 className="size-8 animate-spin text-muted-foreground" />
      <div className="space-y-1">
        <p className="font-medium">{t("Redémarrage de Leazone…")}</p>
        <p className="text-sm text-muted-foreground">
          {message ?? t("Les nouveaux réglages s'appliquent. La page se recharge toute seule.")}
        </p>
      </div>
      {nextUrl && (
        <Button asChild>
          <a href={nextUrl}>
            <ExternalLink /> {t("Ouvrir")} {nextUrl}
          </a>
        </Button>
      )}
      {slow && !nextUrl && (
        <p className="text-sm text-muted-foreground">
          {t("C'est long : regardez les journaux du serveur")} (<code>docker logs leazone</code>){t(", puis rechargez la page.")}
        </p>
      )}
    </div>
  )
}

/** Full screen version of RestartWait (over the application). */
export function RestartOverlay(props: { nextUrl?: string; message?: React.ReactNode }) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-background/90 p-4 backdrop-blur-sm">
      <div className="w-full max-w-md rounded-xl border bg-card p-6 shadow-lg">
        <RestartWait {...props} />
      </div>
    </div>
  )
}
