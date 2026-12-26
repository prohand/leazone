import * as React from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { Loader2 } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { SecondaryZone } from "@/api/types"
import { Field, FormError } from "@/components/form-field"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { fieldError, formError } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { lines } from "@/lib/net"
import { TransferKeyHint, useTransferKeys } from "./transfer-keys"

const NO_KEY = "none"

/** Creates a secondary zone, or changes its primaries (`zone` set). */
export function SecondaryZoneDialog({
  zone,
  open,
  onOpenChange,
  onSaved,
}: {
  zone: SecondaryZone | null
  open: boolean
  onOpenChange: (o: boolean) => void
  onSaved: (z: SecondaryZone) => void
}) {
  const qc = useQueryClient()
  const [name, setName] = React.useState("")
  const [primaries, setPrimaries] = React.useState("")
  const [key, setKey] = React.useState(NO_KEY)
  const keys = useTransferKeys(open)

  const save = useMutation({
    mutationFn: () => {
      const body = { name: name.trim(), primaries: lines(primaries), tsigKeyId: key === NO_KEY ? "" : key }
      return zone?.id
        ? api.put("/dns/secondary-zones/{id}", { params: { id: zone.id }, body })
        : api.post("/dns/secondary-zones", { body })
    },
    meta: { silent: true },
    onSuccess: (z) => {
      void qc.invalidateQueries({ queryKey: qk.secondaryZones })
      toast.success(zone ? t("Zone secondaire modifiée.") : t("Zone secondaire créée : la copie commence."))
      onSaved(z)
    },
  })

  const resetSave = save.reset
  React.useEffect(() => {
    if (open) {
      setName(zone?.name ?? "")
      setPrimaries((zone?.primaries ?? []).map((p) => p.replace(/:53$/, "").replace(/^\[(.*)\]$/, "$1")).join("\n"))
      setKey(zone?.tsigKeyId || NO_KEY)
      resetSave()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- a background refresh must not reset the form
  }, [open])

  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: [name, primaries, key] })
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
            <DialogTitle>{zone ? t("Modifier la zone secondaire {name}", { name: zone.name ?? "" }) : t("Nouvelle zone secondaire")}</DialogTitle>
            <DialogDescription>
              {t("Leazone copie la zone d'un autre serveur DNS et répond à sa place. Les enregistrements se modifient sur l'autre serveur.")}
            </DialogDescription>
          </DialogHeader>
          {!zone && (
            <Field
              label={t("Nom de la zone")}
              htmlFor="sec-name"
              help={t("Le même nom que sur l'autre serveur, ou un réseau pour une zone inverse")}
              error={fieldError(save.error, "name")}
            >
              <Input
                id="sec-name"
                autoFocus
                autoCapitalize="none"
                spellCheck={false}
                value={name}
                placeholder="example.org"
                onChange={(e) => setName(e.target.value)}
              />
            </Field>
          )}
          <Field
            label={t("Serveurs primaires")}
            htmlFor="sec-primaries"
            help={t("Une adresse IP par ligne, avec le port si ce n'est pas 53 (ex. : 192.168.1.5:5353). Le suivant est essayé si le premier ne répond pas.")}
            error={fieldError(save.error, "primaries")}
          >
            <Textarea
              id="sec-primaries"
              rows={3}
              className="font-mono text-sm"
              spellCheck={false}
              value={primaries}
              placeholder="192.168.1.5"
              onChange={(e) => setPrimaries(e.target.value)}
            />
          </Field>
          <Field
            label={t("Clé TSIG (facultatif)")}
            htmlFor="sec-key"
            help={
              <>
                {t("Elle prouve que la copie vient bien du primaire.")} <TransferKeyHint />
              </>
            }
            error={fieldError(save.error, "tsigKeyId")}
          >
            <Select value={key} onValueChange={setKey}>
              <SelectTrigger id="sec-key" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={NO_KEY}>{t("Sans clé")}</SelectItem>
                {keys.items.map((k) => (
                  <SelectItem key={k.id} value={k.id ?? ""}>
                    {k.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          <p className="text-sm text-muted-foreground">
            {t("Le primaire doit autoriser la copie (AXFR, en TCP) depuis l'adresse de Leazone. En cluster, chaque nœud fait sa propre copie : autorisez les deux.")}
          </p>
          <FormError message={formError(save.error, ["name", "primaries", "tsigKeyId"])} />
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => requestOpenChange(false)}>
              {t("Annuler")}
            </Button>
            <Button type="submit" disabled={save.isPending || !primaries.trim() || (!zone && !name.trim())}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {zone ? t("Enregistrer") : t("Créer")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
