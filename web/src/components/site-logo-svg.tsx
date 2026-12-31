import type * as React from "react"
import { logoColor, logoOfDomain, logoOfService } from "@/lib/logos"
import { cn } from "@/lib/utils"

/** The logo itself, or `fallback`. Default export: loaded on demand by site-logo.tsx, with the logos. */
export default function LogoSvg({ domain, service, plain, className, fallback }: { domain?: string; service?: string; plain?: boolean; className?: string; fallback: React.ReactNode }) {
  const icon = service ? logoOfService(service) : logoOfDomain(domain ?? "")
  if (!icon) return fallback
  return (
    <svg
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden
      data-logo={icon.slug}
      className={cn("size-3.5 shrink-0", !plain && "text-(--logo-light) dark:text-(--logo-dark)", className)}
      style={plain ? undefined : ({ "--logo-light": logoColor(icon.hex, "light"), "--logo-dark": logoColor(icon.hex, "dark") } as React.CSSProperties)}
    >
      <path d={icon.path} />
    </svg>
  )
}
