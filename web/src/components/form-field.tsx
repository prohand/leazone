import * as React from "react"
import { RefreshCw } from "lucide-react"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Label } from "@/components/ui/label"
import { errorMessage } from "@/lib/errors"
import { cn } from "@/lib/utils"
import { t } from "@/lib/i18n"

type ControlProps = { "aria-describedby"?: string; "aria-invalid"?: React.AriaAttributes["aria-invalid"] }

/** Gives `attrs` to the element whose id is `id`, at any depth; `found` tells whether there is one. */
function tagControl(node: React.ReactNode, id: string, attrs: (p: ControlProps) => ControlProps): { node: React.ReactNode; found: boolean } {
  let found = false
  const walk = (n: React.ReactNode): React.ReactNode => {
    if (!React.isValidElement<ControlProps & { id?: string; children?: React.ReactNode }>(n)) return n
    if (n.props.id === id) {
      found = true
      return React.cloneElement(n, attrs(n.props))
    }
    const kids = n.props.children
    if (!kids || typeof kids === "function") return n
    const sub = tagControl(kids, id, attrs)
    if (!sub.found) return n
    found = true
    return React.cloneElement(n, undefined, sub.node)
  }
  // A lone child stays alone (asChild components accept only one).
  return { node: Array.isArray(node) ? React.Children.map(node, walk) : walk(node), found }
}

/**
 * Label + control + help text + error message. The control (the element with
 * the id `htmlFor`, else `children` when it is a single element) gets
 * aria-describedby (help and error) and aria-invalid while there is an error.
 */
export function Field({
  label,
  htmlFor,
  help,
  error,
  className,
  children,
}: {
  label: React.ReactNode
  htmlFor?: string
  help?: React.ReactNode
  error?: string
  className?: string
  children: React.ReactNode
}) {
  const auto = React.useId()
  const base = htmlFor || auto
  const helpId = `${base}-help`
  const errorId = `${base}-error`
  let control = children
  // Layout wrappers (<div>…) are left alone: only a control gets the attributes.
  const wrapper =
    React.isValidElement(children) &&
    typeof children.type === "string" &&
    !["input", "textarea", "select", "button"].includes(children.type)
  const attrs = (p: ControlProps): ControlProps => ({
    "aria-describedby": [p["aria-describedby"], help ? helpId : "", error ? errorId : ""].filter(Boolean).join(" ") || undefined,
    "aria-invalid": error ? true : p["aria-invalid"],
  })
  const tagged = htmlFor ? tagControl(children, htmlFor, attrs) : undefined
  if (tagged?.found) control = tagged.node
  else if (React.isValidElement<ControlProps>(children) && !wrapper) control = React.cloneElement(children, attrs(children.props))
  // max-w-3xl: on a wide screen, a field does not stretch over the whole page (hard to read).
  return (
    <div data-field="" className={cn("max-w-3xl space-y-2", className)}>
      <Label htmlFor={htmlFor}>{label}</Label>
      {control}
      {help && (
        <p id={helpId} className="text-xs text-muted-foreground">
          {help}
        </p>
      )}
      {error && (
        <p id={errorId} data-slot="field-error" className="text-sm text-destructive">
          {error}
        </p>
      )}
    </div>
  )
}

/** Form-level error line. */
export function FormError({ message }: { message?: string }) {
  if (!message) return null
  return (
    <p role="alert" className="text-sm text-destructive">
      {message}
    </p>
  )
}

/** Loading failure of a list or a card (instead of a misleading empty state), with a retry button. */
export function LoadError({
  error,
  onRetry,
  retrying,
  className,
}: {
  error: unknown
  onRetry?: () => void
  retrying?: boolean
  className?: string
}) {
  return (
    <Alert variant="destructive" className={className}>
      <AlertDescription className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <span>{t("Chargement impossible : {e}", { e: errorMessage(error) })}</span>
        {onRetry && (
          <Button type="button" variant="outline" size="sm" className="shrink-0" onClick={onRetry} disabled={retrying}>
            <RefreshCw className={cn(retrying && "animate-spin")} /> {t("Réessayer")}
          </Button>
        )}
      </AlertDescription>
    </Alert>
  )
}
