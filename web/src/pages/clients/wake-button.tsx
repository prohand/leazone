import { useMutation } from "@tanstack/react-query"
import { Power } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { Button } from "@/components/ui/button"
import { usePermissions } from "@/hooks/use-cluster"

/** Sends a Wake-on-LAN packet to the client's network. Hidden without the right. */
export function useWake() {
  return useMutation({
    mutationFn: (v: { mac: string; scopeId?: string }) => api.post("/dhcp/wake", { body: { mac: v.mac, scopeId: v.scopeId || undefined } }),
    onSuccess: (r, v) =>
      toast.success(`Paquet de réveil envoyé à ${v.mac}`, {
        description: `Diffusé vers ${r.sentTo}. L'appareil doit avoir le Wake-on-LAN activé (BIOS et carte réseau).`,
      }),
  })
}

export function WakeButton({ mac, scopeId }: { mac: string; scopeId?: string }) {
  const perms = usePermissions()
  const wake = useWake()
  if (!perms.can("leases.release")) return null
  return (
    <Button variant="outline" size="sm" disabled={wake.isPending} onClick={() => wake.mutate({ mac, scopeId })} title="Wake-on-LAN">
      <Power /> Réveiller
    </Button>
  )
}
