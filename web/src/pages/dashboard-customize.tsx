import { ArrowDown, ArrowUp, RotateCcw, SlidersHorizontal } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import {
  dashboardBlocks,
  defaultLayout,
  isDefaultLayout,
  moveBlock,
  toggleBlock,
  type DashboardLayout,
} from "@/lib/dashboard-layout"
import { t } from "@/lib/i18n"

/** t("Personnaliser") button: show, hide and order the blocks of the dashboard (this browser only). */
export function CustomizeDashboard({ layout, onChange }: { layout: DashboardLayout; onChange: (l: DashboardLayout) => void }) {
  const label = (id: string) => dashboardBlocks.find((b) => b.id === id)?.label ?? id
  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button variant="outline" size="sm" data-testid="customize-dashboard">
          <SlidersHorizontal /> {t("Personnaliser")}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-[min(24rem,calc(100vw-2rem))]">
        <p className="text-sm font-medium">{t("Blocs du tableau de bord")}</p>
        <p className="mb-3 text-xs text-muted-foreground">{t("Gardé dans ce navigateur.")}</p>
        <ul className="space-y-1">
          {layout.order.map((id, i) => {
            const visible = !layout.hidden.includes(id)
            return (
              <li key={id} className="flex items-center gap-2 rounded-md px-1 py-1 hover:bg-muted/50">
                <Checkbox
                  id={`block-${id}`}
                  checked={visible}
                  onCheckedChange={(v) => onChange(toggleBlock(layout, id, v === true))}
                />
                <label htmlFor={`block-${id}`} className="min-w-0 flex-1 cursor-pointer text-sm">
                  {label(id)}
                </label>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  disabled={i === 0}
                  onClick={() => onChange(moveBlock(layout, id, -1))}
                  aria-label={t("Monter « {b} »", { b: label(id) })}
                >
                  <ArrowUp />
                </Button>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  disabled={i === layout.order.length - 1}
                  onClick={() => onChange(moveBlock(layout, id, 1))}
                  aria-label={t("Descendre « {b} »", { b: label(id) })}
                >
                  <ArrowDown />
                </Button>
              </li>
            )
          })}
        </ul>
        <Button variant="ghost" size="sm" className="mt-2 w-full" disabled={isDefaultLayout(layout)} onClick={() => onChange(defaultLayout)}>
          <RotateCcw /> {t("Disposition par défaut")}
        </Button>
      </PopoverContent>
    </Popover>
  )
}
