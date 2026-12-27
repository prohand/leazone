import * as React from "react"
import { SlidersHorizontal } from "lucide-react"
import { Button } from "@/components/ui/button"
import { t } from "@/lib/i18n"
import { cn } from "@/lib/utils"

/**
 * Filters of a list, inside a wrapping flex row. On a phone they would take most of the screen: they are
 * behind one button, which says how many are set so that a short list is never a surprise.
 */
export function Filters({ active, children }: { active: number; children: React.ReactNode }) {
  const [open, setOpen] = React.useState(false)
  const id = React.useId()
  return (
    <>
      <Button
        type="button"
        variant="outline"
        className="shrink-0 sm:hidden"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen(!open)}
        data-testid="filters-toggle"
      >
        <SlidersHorizontal /> {t("Filtres")}
        {active > 0 && (
          <span className="flex size-5 items-center justify-center rounded-full bg-primary text-xs text-primary-foreground tabular-nums">
            {active}
            <span className="sr-only"> {t(active > 1 ? "filtres actifs" : "filtre actif")}</span>
          </span>
        )}
      </Button>
      <div
        id={id}
        className={cn(
          open ? "max-sm:grid" : "max-sm:hidden",
          "max-sm:order-last max-sm:w-full max-sm:grid-cols-2 max-sm:items-center max-sm:gap-2 max-sm:rounded-lg max-sm:border max-sm:bg-card max-sm:p-3 max-sm:[&_[data-slot=select-trigger]]:w-full sm:contents",
        )}
      >
        {children}
      </div>
    </>
  )
}
