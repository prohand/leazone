import { Loader2 } from "lucide-react"
import { cn } from "@/lib/utils"
import { t } from "@/lib/i18n"

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cn("size-4 animate-spin text-muted-foreground", className)} aria-label={t("Chargement")} />
}

export function FullScreenSpinner() {
  return (
    <div className="flex min-h-svh items-center justify-center">
      <Spinner className="size-6" />
    </div>
  )
}

export function BlockSpinner() {
  return (
    <div className="flex items-center justify-center py-16">
      <Spinner className="size-5" />
    </div>
  )
}
