import type { LucideIcon } from "lucide-react"
import { cn } from "@/lib/utils"

/** Literal class names (Tailwind only generates what it sees). */
const tones = {
  brand: "bg-brand/12 text-brand ring-brand/25",
  queries: "bg-series-1/12 text-series-1 ring-series-1/25",
  blocked: "bg-series-2/12 text-series-2 ring-series-2/25",
  cached: "bg-series-3/12 text-series-3 ring-series-3/25",
  time: "bg-series-4/12 text-series-4 ring-series-4/25",
  ok: "bg-success/12 text-success ring-success/25",
  warning: "bg-warning/12 text-warning ring-warning/25",
  error: "bg-destructive/12 text-destructive ring-destructive/25",
  off: "bg-muted text-muted-foreground ring-border",
} as const

export type IconTone = keyof typeof tones

/** Icon on a tinted square. Decoration: the text beside it says the same thing. */
export function IconTile({ icon: Icon, tone = "brand", className }: { icon: LucideIcon; tone?: IconTone; className?: string }) {
  return (
    <span className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg ring-1 ring-inset [&>svg]:size-[55%]", tones[tone], className)} aria-hidden>
      <Icon />
    </span>
  )
}
