import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Loader2, Network, Plus, Split } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { dnsViewsQuery, qk } from "@/api/queries"
import type { DnsView } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { EmptyState } from "@/components/empty-state"
import { Field, FormError, LoadError } from "@/components/form-field"
import { BlockSpinner } from "@/components/spinner"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { fieldError, formError } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { lines } from "@/lib/net"

/** Views (split-horizon DNS): named networks whose clients get their own records. */
export function DnsViewsCard() {
  const qc = useQueryClient()
  const list = useQuery(dnsViewsQuery)
  const [editing, setEditing] = React.useState<{ view: DnsView | null } | null>(null)
  const [deleting, setDeleting] = React.useState<DnsView | null>(null)
  const remove = useMutation({
    mutationFn: (id: string) => api.delete("/dns/views/{id}", { params: { id } }),
    onSuccess: () => {
      toast.success(t("Vue supprimée."))
      void qc.invalidateQueries({ queryKey: qk.dnsViews })
    },
  })
  const items = list.data?.items ?? []
  return (
    <Card data-testid="dns-views-card">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1.5">
          <CardTitle icon={Split}>{t("Vues : réponses selon le réseau")}</CardTitle>
          <CardDescription>
            {t(
              "Une vue regroupe des réseaux (ex. : VPN). Dans une zone, un enregistrement A, AAAA ou CNAME peut être réservé à une vue : ses clients le reçoivent à la place de la réponse normale. Un client appartient à une seule vue, celle du réseau le plus précis.",
            )}
          </CardDescription>
        </div>
        <Button onClick={() => setEditing({ view: null })}>
          <Plus /> {t("Créer une vue")}
        </Button>
      </CardHeader>
      <CardContent>
        {list.isPending ? (
          <BlockSpinner />
        ) : list.isLoadingError ? (
          <LoadError error={list.error} onRetry={() => void list.refetch()} retrying={list.isFetching} />
        ) : items.length === 0 ? (
          <EmptyState icon={Network} title={t("Aucune vue")} description={t("Tous les réseaux reçoivent les mêmes réponses.")} />
        ) : (
          <div className="rounded-lg border">
            <Table stacked>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{t("Nom")}</TableHead>
                  <TableHead>{t("Réseaux")}</TableHead>
                  <TableHead>{t("Enregistrements")}</TableHead>
                  <TableHead>
                    <span className="sr-only">{t("Actions")}</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((v) => (
                  <TableRow key={v.id}>
                    <TableCell label={t("Nom")} className="font-medium">
                      {v.name}
                    </TableCell>
                    <TableCell label={t("Réseaux")} className="font-mono text-xs whitespace-normal">
                      {(v.networks ?? []).join(", ")}
                    </TableCell>
                    <TableCell label={t("Enregistrements")} className="tabular-nums">
                      {v.records ?? 0}
                    </TableCell>
                    <TableCell className="space-x-2 text-right whitespace-nowrap">
                      <Button variant="outline" size="sm" onClick={() => setEditing({ view: v })}>
                        {t("Modifier")}
                      </Button>
                      <Button variant="outline" size="sm" onClick={() => setDeleting(v)}>
                        {t("Supprimer")}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
      <ViewDialog view={editing?.view ?? null} open={!!editing} onOpenChange={(o) => !o && setEditing(null)} />
      <ConfirmDialog
        open={!!deleting}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={t("Supprimer cette vue ?")}
        description={t("Les réseaux de « {name} » recevront les réponses normales.", { name: deleting?.name ?? "" })}
        confirmLabel={t("Supprimer")}
        destructive
        onConfirm={() => deleting?.id && remove.mutateAsync(deleting.id)}
      />
    </Card>
  )
}

function ViewDialog({ view, open, onOpenChange }: { view: DnsView | null; open: boolean; onOpenChange: (o: boolean) => void }) {
  const qc = useQueryClient()
  const [name, setName] = React.useState("")
  const [networks, setNetworks] = React.useState("")
  const save = useMutation({
    mutationFn: () => {
      const body = { name: name.trim(), networks: lines(networks) }
      return view?.id ? api.put("/dns/views/{id}", { params: { id: view.id }, body }) : api.post("/dns/views", { body })
    },
    meta: { silent: true },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.dnsViews })
      toast.success(view ? t("Vue modifiée.") : t("Vue créée."))
      onOpenChange(false)
    },
  })
  const resetSave = save.reset
  React.useEffect(() => {
    if (open) {
      setName(view?.name ?? "")
      setNetworks((view?.networks ?? []).join("\n"))
      resetSave()
    }
  }, [open, view, resetSave])

  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: [name, networks] })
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
            <DialogTitle>{view ? t("Modifier la vue") : t("Créer une vue")}</DialogTitle>
            <DialogDescription>{t("Les clients de ces réseaux reçoivent les enregistrements réservés à cette vue.")}</DialogDescription>
          </DialogHeader>
          <Field label={t("Nom")} htmlFor="view-name" error={fieldError(save.error, "name")}>
            <Input id="view-name" autoFocus value={name} placeholder="VPN" maxLength={50} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field
            label={t("Réseaux")}
            htmlFor="view-networks"
            help={t("Un réseau par ligne, en IPv4 ou IPv6. Ex. : 10.8.0.0/24")}
            error={fieldError(save.error, "networks")}
          >
            <Textarea
              id="view-networks"
              rows={4}
              className="font-mono text-sm"
              spellCheck={false}
              value={networks}
              placeholder={"10.8.0.0/24\nfd00:8::/64"}
              onChange={(e) => setNetworks(e.target.value)}
            />
          </Field>
          <FormError message={formError(save.error, ["name", "networks"])} />
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => requestOpenChange(false)}>
              {t("Annuler")}
            </Button>
            <Button type="submit" disabled={save.isPending || !name.trim() || !networks.trim()}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {view ? t("Enregistrer") : t("Créer")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
