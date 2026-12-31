import { LockKeyhole, LockKeyholeOpen } from "lucide-react"
import type { KeyExchange as KeyExchangeInfo } from "@/api/types"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { t } from "@/lib/i18n"
import { cn } from "@/lib/utils"

/** Whether what is recorded today on a TLS connection stays unreadable for a future quantum computer. */
export function KeyExchange({ value, className }: { value: KeyExchangeInfo; className?: string }) {
  const Icon = value.postQuantum ? LockKeyhole : LockKeyholeOpen
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span
          tabIndex={0}
          data-testid="key-exchange"
          className={cn("inline-flex cursor-help items-center gap-1 whitespace-nowrap", value.postQuantum ? "text-success" : "text-warning", className)}
        >
          <Icon className="size-3.5" aria-hidden /> {value.postQuantum ? t("post-quantique") : t("classique")}
        </span>
      </TooltipTrigger>
      <TooltipContent className="max-w-xs">
        {value.postQuantum
          ? t("Échange de clés {name} : une copie de ce trafic restera illisible, même pour un futur ordinateur quantique.", { name: value.name })
          : t("Échange de clés {name} : une copie de ce trafic pourrait être déchiffrée plus tard. L'autre côté ne connaît pas l'échange post-quantique : mettez-le à jour.", {
              name: value.name || "RSA",
            })}
      </TooltipContent>
    </Tooltip>
  )
}
