import * as React from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { Loader2 } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { Zone } from "@/api/types"
import { Field, FormError } from "@/components/form-field"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import { fieldError, formError } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { lines } from "@/lib/net"
import { TransferKeyHint, useTransferKeys } from "./transfer-keys"

/** Who may copy a zone (AXFR) and who is told of its changes (NOTIFY). */
export function ZoneTransferDialog({ zone, open, onOpenChange }: { zone: Zone; open: boolean; onOpenChange: (o: boolean) => void }) {
  const qc = useQueryClient()
  const id = zone.id ?? ""
  const [networks, setNetworks] = React.useState("")
  const [notify, setNotify] = React.useState("")
  const [chosen, setChosen] = React.useState<string[]>([])
  const keys = useTransferKeys(open)

  const save = useMutation({
    mutationFn: () =>
      api.put("/dns/zones/{id}/transfer", { params: { id }, body: { networks: lines(networks), notify: lines(notify), keys: chosen } }),
    meta: { silent: true },
    onSuccess: (z) => {
      qc.setQueryData(qk.zone(id), z)
      void qc.invalidateQueries({ queryKey: qk.zones, exact: true })
      toast.success(t("Transferts de la zone enregistrés."))
      onOpenChange(false)
    },
  })

  const resetSave = save.reset
  React.useEffect(() => {
    if (open) {
      setNetworks((zone.transfer?.networks ?? []).map((n) => n.replace(n.includes(":") ? /\/128$/ : /\/32$/, "")).join("\n"))
      setNotify((zone.transfer?.notify ?? []).join("\n"))
      setChosen(zone.transfer?.keys ?? [])
      resetSave()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- a background refresh must not reset the form
  }, [open])

  const nobody = !networks.trim() && chosen.length === 0
  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: [networks, notify, chosen] })
  return (
    <Dialog open={open} onOpenChange={requestOpenChange}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-lg">
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            save.mutate()
          }}
        >
          <DialogHeader>
            <DialogTitle>{t("Transferts de {name}", { name: zone.name ?? "" })}</DialogTitle>
            <DialogDescription>
              {t("Autorise d'autres serveurs DNS (secondaires) à copier toute la zone, noms DHCP compris. Par défaut, personne ne peut le faire.")}
            </DialogDescription>
          </DialogHeader>
          <Field
            label={t("Adresses autorisées")}
            htmlFor="xfr-networks"
            help={t("Une adresse IP ou un réseau par ligne. Ex. : 192.168.1.6 ou 10.0.0.0/24")}
            error={fieldError(save.error, "networks")}
          >
            <Textarea
              id="xfr-networks"
              rows={3}
              className="font-mono text-sm"
              spellCheck={false}
              value={networks}
              placeholder="192.168.1.6"
              onChange={(e) => setNetworks(e.target.value)}
            />
          </Field>
          <div className="space-y-2" role="group" aria-labelledby="xfr-keys-label">
            <Label id="xfr-keys-label">{t("Clés TSIG acceptées")}</Label>
            {keys.items.map((k) => (
              <div key={k.id} className="flex items-center gap-2">
                <Checkbox
                  id={`xfr-key-${k.id}`}
                  checked={chosen.includes(k.id ?? "")}
                  onCheckedChange={(v) => setChosen((cur) => (v === true ? [...cur, k.id ?? ""] : cur.filter((x) => x !== k.id)))}
                />
                <Label htmlFor={`xfr-key-${k.id}`} className="font-mono text-sm font-normal">
                  {k.name}
                </Label>
              </div>
            ))}
            <p className="text-xs text-muted-foreground">
              {t("Si vous indiquez des adresses et une clé, les deux sont exigées.")} <TransferKeyHint />
            </p>
            {fieldError(save.error, "keys") && <p className="text-sm text-destructive">{fieldError(save.error, "keys")}</p>}
          </div>
          <Field
            label={t("Serveurs à prévenir (facultatif)")}
            htmlFor="xfr-notify"
            help={t("Une adresse IP par ligne, avec le port si ce n'est pas 53. Ils reçoivent un message (NOTIFY) à chaque changement et copient la zone aussitôt.")}
            error={fieldError(save.error, "notify")}
          >
            <Textarea
              id="xfr-notify"
              rows={2}
              className="font-mono text-sm"
              spellCheck={false}
              value={notify}
              placeholder="192.168.1.6"
              onChange={(e) => setNotify(e.target.value)}
            />
          </Field>
          <p className="text-sm text-muted-foreground" aria-live="polite">
            {nobody
              ? t("Personne ne peut copier cette zone.")
              : t("Une zone signée (DNSSEC) est copiée avec ses signatures. Les enregistrements réservés à une vue ne sont pas copiés.")}
          </p>
          <FormError message={formError(save.error, ["networks", "keys", "notify"])} />
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => requestOpenChange(false)}>
              {t("Annuler")}
            </Button>
            <Button type="submit" disabled={save.isPending || keys.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {t("Enregistrer")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
