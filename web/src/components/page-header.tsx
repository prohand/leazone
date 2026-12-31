import type * as React from "react"
import type { LucideIcon } from "lucide-react"
import { useLocation } from "react-router"
import { IconTile } from "@/components/icon-tile"
import { pageIcon } from "@/lib/nav"

export function PageHeader({
  title,
  description,
  actions,
  icon,
}: {
  title: string
  description?: React.ReactNode
  actions?: React.ReactNode
  /** Instead of the icon that the page has in the menu. */
  icon?: LucideIcon
}) {
  const { pathname } = useLocation()
  const Icon = icon ?? pageIcon(pathname)
  return (
    <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div className="flex min-w-0 items-start gap-3">
        {Icon && <IconTile icon={Icon} className="size-10 rounded-xl max-sm:hidden" />}
        <div className="min-w-0 space-y-1">
          <h1 className="text-[1.625rem] leading-tight font-bold tracking-tight">{title}</h1>
          {description && <p className="text-sm text-muted-foreground">{description}</p>}
        </div>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}
