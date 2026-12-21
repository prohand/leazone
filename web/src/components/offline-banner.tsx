import * as React from "react"
import { useQueryClient } from "@tanstack/react-query"
import { Loader2, RefreshCw, WifiOff } from "lucide-react"
import { getConnectivity, probe, subscribe } from "@/api/connectivity"
import { Button } from "@/components/ui/button"
import { LOCALE } from "@/lib/format"
import { t } from "@/lib/i18n"

/** Delays between two checks while the server does not answer (seconds). */
const RETRY = [3, 5, 10, 15, 30]

function useConnectivity() {
  return React.useSyncExternalStore(subscribe, getConnectivity)
}

function useBrowserOnline() {
  return React.useSyncExternalStore(
    (cb) => {
      window.addEventListener("online", cb)
      window.addEventListener("offline", cb)
      return () => {
        window.removeEventListener("online", cb)
        window.removeEventListener("offline", cb)
      }
    },
    () => navigator.onLine,
  )
}

/**
 * Red bar while the Leazone server does not answer: says since when, checks
 * again on its own (3 s, 5 s… then every 30 s) and reloads the data of the
 * page as soon as it is back.
 */
export function OfflineBanner() {
  const qc = useQueryClient()
  const { offline, since } = useConnectivity()
  const online = useBrowserOnline()
  const [next, setNext] = React.useState(0) // seconds before the next check
  const [checking, setChecking] = React.useState(false)
  const [attempt, setAttempt] = React.useState(0) // failed checks so far
  const running = React.useRef(false)
  const wasOffline = React.useRef(false)

  // One check at a time (timer, button, network back).
  const check = React.useCallback(async () => {
    if (running.current) return
    running.current = true
    setChecking(true)
    const ok = await probe()
    running.current = false
    setChecking(false)
    if (!ok) setAttempt((n) => n + 1)
  }, [])

  // Back online: reload what the page shows.
  React.useEffect(() => {
    if (offline) wasOffline.current = true
    else if (wasOffline.current) {
      wasOffline.current = false
      setAttempt(0)
      void qc.invalidateQueries()
    }
  }, [offline, qc])

  // Countdown to the next automatic check, started again after each check.
  React.useEffect(() => {
    if (!offline || checking) return
    let left = RETRY[Math.min(attempt, RETRY.length - 1)]
    setNext(left)
    const t = window.setInterval(() => {
      left--
      if (left > 0) return setNext(left)
      window.clearInterval(t)
      void check()
    }, 1000)
    return () => window.clearInterval(t)
  }, [offline, checking, attempt, check])

  // The browser got its network back: check at once.
  React.useEffect(() => {
    if (online && getConnectivity().offline) void check()
  }, [online, check])

  if (!offline) return null
  const time = new Date(since).toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" })
  return (
    <div
      role="alert"
      data-testid="offline-banner"
      className="flex flex-wrap items-center justify-center gap-x-3 gap-y-1 bg-destructive px-4 py-2 text-center text-sm font-medium text-white dark:bg-red-700"
    >
      <span className="inline-flex items-center gap-2">
        <WifiOff className="size-4 shrink-0" />
        {online ? t("Le serveur Leazone ne répond plus (depuis {t}).", { t: time }) : t("Votre appareil n'est plus connecté au réseau.")}
      </span>
      <span className="text-white/85">
        {checking ? t("Nouvel essai…") : t("Nouvel essai dans {n} s.", { n: next })} {t("Les données affichées peuvent être anciennes.")}
      </span>
      <Button
        size="sm"
        variant="outline"
        className="h-7 border-white/60 bg-transparent text-white hover:bg-white/15 hover:text-white"
        disabled={checking}
        onClick={() => void check()}
      >
        {checking ? <Loader2 className="animate-spin" /> : <RefreshCw />}
        {t("Réessayer")}
      </Button>
    </div>
  )
}
