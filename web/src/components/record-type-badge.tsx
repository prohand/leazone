import { Badge } from "@/components/ui/badge"
import { cn } from "@/lib/utils"

/** Same colour for the same kind of record: addresses, aliases, mail, servers, text. */
const tint: Record<string, string> = {
  A: "bg-blue-500/12 text-blue-700 dark:text-blue-300",
  AAAA: "bg-violet-500/12 text-violet-700 dark:text-violet-300",
  CNAME: "bg-emerald-500/12 text-emerald-700 dark:text-emerald-300",
  MX: "bg-orange-500/12 text-orange-700 dark:text-orange-300",
  NS: "bg-cyan-500/12 text-cyan-700 dark:text-cyan-300",
  SRV: "bg-pink-500/12 text-pink-700 dark:text-pink-300",
  PTR: "bg-teal-500/12 text-teal-700 dark:text-teal-300",
  TXT: "bg-slate-500/12 text-slate-700 dark:text-slate-300",
}

export function RecordTypeBadge({ type }: { type?: string }) {
  return (
    <Badge variant="outline" className={cn("min-w-14 font-mono", tint[type ?? ""] && cn("border-transparent", tint[type ?? ""]))}>
      {type}
    </Badge>
  )
}
