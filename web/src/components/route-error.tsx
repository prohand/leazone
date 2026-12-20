import * as React from "react"
import { isRouteErrorResponse, useRouteError } from "react-router"
import { RefreshCw, TriangleAlert } from "lucide-react"
import { Button } from "@/components/ui/button"
import { FullScreenSpinner } from "@/components/spinner"
import { t } from "@/lib/i18n"

/*
 * After an update of Leazone, a tab opened before it still runs the old
 * page: the code of the next page it opens has another file name on the
 * server ("dashboard-<hash>.js") and cannot be loaded. Reloading the page
 * fetches the new version. One automatic reload only (no loop when the
 * file is really missing, for example behind a broken proxy).
 */

const RELOAD_KEY = "leazone:chunk-reload"

/** True for the error of a page code file (JS chunk) that could not be loaded. */
export function isChunkLoadError(err: unknown): boolean {
  const msg = err instanceof Error ? `${err.name} ${err.message}` : String(err ?? "")
  return /dynamically imported module|Importing a module script failed|ChunkLoadError|Unable to preload CSS|error loading dynamically/i.test(
    msg,
  )
}

/** Reloads the page once per minute at most; false when it already did. */
export function reloadForNewVersion(): boolean {
  let last = 0
  try {
    last = Number(sessionStorage.getItem(RELOAD_KEY) ?? 0)
  } catch {
    // storage blocked: reload anyway, the guard below still limits to one try
  }
  if (Date.now() - last < 60_000) return false
  try {
    sessionStorage.setItem(RELOAD_KEY, String(Date.now()))
  } catch {
    // ignore
  }
  window.location.reload()
  return true
}

export function RouteError() {
  const error = useRouteError()
  const chunk = isChunkLoadError(error)
  const [reloading] = React.useState(() => chunk && reloadForNewVersion())

  if (reloading) return <FullScreenSpinner />

  let detail = ""
  if (isRouteErrorResponse(error)) detail = `${error.status} ${error.statusText}`
  else if (error instanceof Error) detail = error.message
  else detail = String(error ?? "")

  return (
    <div className="flex min-h-svh items-center justify-center p-6">
      <div className="max-w-md space-y-4 text-center">
        <TriangleAlert className="mx-auto size-10 text-warning" />
        <h1 className="text-lg font-semibold">
          {chunk ? t("Une nouvelle version de Leazone est disponible") : t("Une erreur est survenue")}
        </h1>
        <p className="text-sm text-muted-foreground">
          {chunk
            ? t("La page n'a pas pu charger un de ses fichiers. Rechargez la page. Si l'erreur revient, videz le cache du navigateur ou vérifiez le reverse proxy.")
            : t("Rechargez la page. Si l'erreur revient, consultez les journaux de Leazone.")}
        </p>
        {detail && <p className="font-mono text-xs break-all text-muted-foreground">{detail}</p>}
        <Button onClick={() => window.location.reload()}>
          <RefreshCw /> {t("Recharger la page")}
        </Button>
      </div>
    </div>
  )
}
