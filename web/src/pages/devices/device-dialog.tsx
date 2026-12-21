import * as React from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { Loader2, Shuffle } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { InventoryDevice } from "@/api/types"
import { Field, FormError } from "@/components/form-field"
import { WriteGuard } from "@/components/read-only"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { fieldError, formError } from "@/lib/errors"
import { t } from "@/lib/i18n"

/** "tv, salon ," -> ["tv", "salon"] (each tag once). */
export const parseTags = (text: string) => [...new Set(text.split(",").map((x) => x.trim()).filter(Boolean))]

/** Private (random) MAC address: says nothing about the manufacturer and may change. */
export function RandomMacBadge() {
  return (
    <Badge
      variant="outline"
      className="text-muted-foreground"
      title={t("Adresse privée choisie par l'appareil : pas de fabricant, et elle peut changer. Vous pouvez couper cette option dans les réglages Wi-Fi de l'appareil.")}
      data-testid="random-mac"
    >
      <Shuffle /> {t("MAC aléatoire")}
    </Badge>
  )
}

export function TagList({ tags, onPick }: { tags: string[]; onPick?: (tag: string) => void }) {
  return tags.map((x) => (
    <Badge key={x} variant="secondary" asChild={!!onPick} className="max-w-40">
      {onPick ? (
        <button type="button" className="cursor-pointer truncate hover:underline" title={t("Montrer les appareils « {n} »", { n: x })} onClick={() => onPick(x)}>
          {x}
        </button>
      ) : (
        <span className="truncate">{x}</span>
      )}
    </Badge>
  ))
}

/** Name, note and tags of a device (known by its MAC or IP address). */
export function DeviceDialog({
  id,
  device,
  allTags = [],
  onClose,
}: {
  id: string
  device?: InventoryDevice
  /** Tags already used, offered under the field. */
  allTags?: string[]
  onClose: () => void
}) {
  const qc = useQueryClient()
  const [form, setForm] = React.useState({
    name: device?.name ?? "",
    note: device?.note ?? "",
    tags: (device?.tags ?? []).join(", "),
  })
  const set = (p: Partial<typeof form>) => setForm((f) => ({ ...f, ...p }))
  const requestOpenChange = useDiscardGuard({ open: true, onOpenChange: (o) => !o && onClose(), value: form })
  const save = useMutation({
    mutationFn: () => api.put("/devices/{id}", { params: { id }, body: { name: form.name.trim(), note: form.note.trim(), tags: parseTags(form.tags) } }),
    meta: { silent: true },
    onSuccess: () => {
      toast.success(t("Appareil enregistré."))
      void qc.invalidateQueries({ queryKey: qk.dhcp })
      void qc.invalidateQueries({ queryKey: qk.dashboard })
      void qc.invalidateQueries({ queryKey: qk.logs })
      onClose()
    },
  })
  const used = parseTags(form.tags)
  const offered = allTags.filter((x) => !used.includes(x)).slice(0, 12)
  return (
    <Dialog open onOpenChange={requestOpenChange}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-lg">
        <form
          className="space-y-4"
          noValidate
          onSubmit={(e) => {
            e.preventDefault()
            save.mutate()
          }}
        >
          <DialogHeader>
            <DialogTitle>{t("Nom et étiquettes")}</DialogTitle>
            <DialogDescription>
              <span className="font-mono">{id}</span>
              {device?.hostname && ` · ${device.hostname}`}
            </DialogDescription>
          </DialogHeader>
          <Field label={t("Nom")} htmlFor="dev-name" error={fieldError(save.error, "name")} help={t("Affiché à la place du nom d'hôte. Le DNS n'est pas modifié.")}>
            <Input id="dev-name" autoFocus maxLength={64} value={form.name} onChange={(e) => set({ name: e.target.value })} placeholder={device?.hostname || t("Télé du salon")} />
          </Field>
          <Field label={t("Étiquettes")} htmlFor="dev-tags" error={fieldError(save.error, "tags")} help={t("Séparées par des virgules, 10 au plus.")}>
            <Input id="dev-tags" value={form.tags} onChange={(e) => set({ tags: e.target.value })} placeholder={t("caméra, enfants")} />
          </Field>
          {offered.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {offered.map((x) => (
                <Button key={x} type="button" variant="outline" size="sm" className="h-7 rounded-full px-2.5 text-xs" onClick={() => set({ tags: [...used, x].join(", ") })}>
                  + {x}
                </Button>
              ))}
            </div>
          )}
          <Field label={t("Note")} htmlFor="dev-note" error={fieldError(save.error, "note")}>
            <Textarea id="dev-note" rows={3} maxLength={1000} value={form.note} onChange={(e) => set({ note: e.target.value })} />
          </Field>
          <FormError message={formError(save.error, ["name", "tags", "note"])} />
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => requestOpenChange(false)}>
              {t("Annuler")}
            </Button>
            <WriteGuard>
              <Button type="submit" disabled={save.isPending}>
                {save.isPending && <Loader2 className="animate-spin" />}
                {t("Enregistrer")}
              </Button>
            </WriteGuard>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
