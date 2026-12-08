import type * as React from "react"
import { CircleHelp } from "lucide-react"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { cn } from "@/lib/utils"

/** Small "?" that shows a short explanation on hover or keyboard focus. */
export function HelpTip({ label, children, className }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <button
          type="button"
          aria-label={label}
          className={cn("inline-flex cursor-help align-middle text-muted-foreground hover:text-foreground focus-visible:text-foreground focus-visible:outline-none", className)}
          onClick={(e) => e.preventDefault()}
        >
          <CircleHelp className="size-3.5" aria-hidden />
        </button>
      </TooltipTrigger>
      <TooltipContent className="max-w-xs text-left font-normal">{children}</TooltipContent>
    </Tooltip>
  )
}
