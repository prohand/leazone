import * as React from "react"
import { House } from "lucide-react"
import { isLocalName, siteInitial } from "@/lib/domain-name"
import { cn } from "@/lib/utils"

/*
 * Logo of a site or of a service, from the set built into the interface: no
 * request goes to the site. A letter for the others, a house for a local name.
 * Decoration: the name is always beside it.
 */

// Logos not loaded (server restarting): the letters are enough.
const LogoSvg = React.lazy(() => import("./site-logo-svg").catch(() => ({ default: ({ fallback }: { fallback: React.ReactNode }) => fallback })))

function Letter({ children, className }: { children: string; className?: string }) {
  return (
    <span aria-hidden className={cn("inline-flex size-3.5 shrink-0 items-center justify-center rounded-[3px] bg-muted-foreground/20 font-sans text-[9px] leading-none font-bold text-muted-foreground", className)}>
      {children}
    </span>
  )
}

export function SiteLogo({ domain, className }: { domain?: string; className?: string }) {
  const name = domain ?? ""
  if (isLocalName(name)) return <House aria-hidden className={cn("size-3.5 shrink-0 text-muted-foreground", className)} />
  const letter = <Letter className={className}>{siteInitial(name)}</Letter>
  return (
    <React.Suspense fallback={letter}>
      <LogoSvg domain={name} className={className} fallback={letter} />
    </React.Suspense>
  )
}

/** Logo of a service of the blocking page. `plain`: in the colour of the text, on a coloured button. */
export function ServiceLogo({ id, name, plain, className }: { id: string; name: string; plain?: boolean; className?: string }) {
  const letter = <Letter className={cn(plain && "bg-current/20 text-current", className)}>{(name[0] ?? "?").toUpperCase()}</Letter>
  return (
    <React.Suspense fallback={letter}>
      <LogoSvg service={id} plain={plain} className={className} fallback={letter} />
    </React.Suspense>
  )
}
