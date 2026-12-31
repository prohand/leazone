import { createElement } from "react"
import { deviceIcon } from "@/lib/device-icon"
import { cn } from "@/lib/utils"

/** Kind of device, guessed from its names (see lib/device-icon). Decoration only. */
export function DeviceIcon({ names, className }: { names: (string | null | undefined)[]; className?: string }) {
  return createElement(deviceIcon(...names), { className: cn("size-4 shrink-0 text-muted-foreground", className), "aria-hidden": true })
}
