import * as React from "react"
import { useLocation } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Loader2, Pencil, Plus, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk, reservations6Query, scopes6Query } from "@/api/queries"
import type { Reservation6, Reservation6Input, Scope6 } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { DataTable, SortHeader, type ColumnDef } from "@/components/data-table"
import { Field, FormError } from "@/components/form-field"
import { WriteGuard } from "@/components/read-only"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { useDiscardGuard } from "@/components/unsaved-changes"
import { useUndoToast } from "@/components/undo-toast"
import { usePermissions } from "@/hooks/use-cluster"
import { fieldError, formError } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { ipv6Key } from "@/lib/net"

/** IPv6 reservations, under the IPv4 ones. Nothing without an IPv6 scope. */
export function Reservations6() {
  const qc = useQueryClient()
  const perms = usePermissions()
  const canWrite = perms.can("leases.write")
  const scopes = useQuery(scopes6Query)
  const scopeItems = scopes.data?.items ?? []
  const some = scopeItems.length > 0
  const list = useQuery({ ...reservations6Query, enabled: some })
  const [editing, setEditing] = React.useState<{ r: Reservation6 | null } | null>(null)
  const [deleting, setDeleting] = React.useState<Reservation6 | null>(null)
  const undoToast = useUndoToast()
  const remove = useMutation({
    mutationFn: (id: string) => api.deleteTracked("/dhcp/v6/reservations/{id}", { params: { id } }),
    onSuccess: (entry) => {
      undoToast(t("Réservation IPv6 supprimée."), entry)
      void qc.invalidateQueries({ queryKey: qk.dhcp })
    },
  })
  // "Réservations IPv6" of a scope lands here with #ipv6.
  const ref = React.useRef<HTMLElement>(null)
  const { hash } = useLocation()
  React.useEffect(() => {
    if (some && hash === "#ipv6") ref.current?.scrollIntoView()
  }, [some, hash])

  const columns = React.useMemo<ColumnDef<Reservation6>[]>(
    () => [
      {
        accessorKey: "ip",
        header: ({ column }) => <SortHeader column={column} title="IP" />,
        sortFn: (a, b) => ipv6Key(a.original.ip).localeCompare(ipv6Key(b.original.ip)),
        cell: ({ row }) => (
          <div>
            <span className="font-mono text-sm break-all">{row.original.ip}</span>
            {/* Narrow screens: the other columns are hidden. */}
            <span className="block text-xs text-muted-foreground @lg:hidden">{row.original.hostname || row.original.mac}</span>
          </div>
        ),
      },
      {
        accessorKey: "hostname",
        header: ({ column }) => <SortHeader column={column} title={t("Nom d'hôte")} />,
        meta: { className: "hidden @lg:table-cell" },
        cell: ({ row }) => row.original.hostname || <span className="text-muted-foreground">—</span>,
      },
      {
        id: "device",
        accessorFn: (r) => `${r.mac} ${r.duid} ${r.description}`,
        header: t("Appareil"),
        enableSorting: false,
        meta: { className: "hidden @2xl:table-cell" },
        cell: ({ row }) => (
          <div className="font-mono text-xs">
            {row.original.mac && <span className="block">{row.original.mac}</span>}
            {row.original.duid && (
              <span className="block max-w-56 truncate text-muted-foreground" title={`DUID ${row.original.duid}`}>
                DUID {row.original.duid}
              </span>
            )}
          </div>
        ),
      },
      {
        accessorKey: "scopeName",
        header: ({ column }) => <SortHeader column={column} title={t("Étendue")} />,
        meta: { className: "hidden @4xl:table-cell" },
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("Actions")}</span>,
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) =>
          canWrite && (
            <div className="flex justify-end">
              <Button variant="ghost" size="icon-sm" aria-label={t("Modifier {n}", { n: row.original.ip })} onClick={() => setEditing({ r: row.original })}>
                <Pencil />
              </Button>
              <Button variant="ghost" size="icon-sm" aria-label={t("Supprimer {n}", { n: row.original.ip })} onClick={() => setDeleting(row.original)}>
                <Trash2 />
              </Button>
            </div>
          ),
      },
    ],
    [canWrite],
  )

  if (!some) return null
  return (
    <section ref={ref} className="mt-8 scroll-mt-20" data-testid="reservations6">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-semibold">{t("Réservations IPv6")}</h2>
        {perms.allowed("leases.write") && (
          <WriteGuard>
            <Button variant="outline" onClick={() => setEditing({ r: null })}>
              <Plus /> {t("Nouvelle réservation IPv6")}
            </Button>
          </WriteGuard>
        )}
      </div>
      <div className="@container">
        <DataTable
          columns={columns}
          data={list.data?.items}
          loading={list.isPending}
          error={list.error}
          onRetry={() => void list.refetch()}
          retrying={list.isFetching}
          getRowId={(r) => r.id}
          searchPlaceholder={t("IP, DUID, MAC, nom…")}
          initialSorting={[{ id: "ip", desc: false }]}
          empty={t("Aucune réservation IPv6. Astuce : « Convertir en réservation » depuis un bail IPv6 évite de recopier le DUID.")}
        />
      </div>
      <Reservation6Dialog open={!!editing} onOpenChange={(o) => !o && setEditing(null)} reservation={editing?.r ?? null} scopes={scopeItems} />
      {deleting && (
        <ConfirmDialog
          open
          onOpenChange={(o) => !o && setDeleting(null)}
          title={t("Supprimer la réservation de {ip} ?", { ip: deleting.ip })}
          description={t("L'appareil pourra recevoir une autre adresse à son prochain renouvellement.")}
          confirmLabel={t("Supprimer")}
          destructive
          onConfirm={() => remove.mutateAsync(deleting.id)}
        />
      )}
    </section>
  )
}

const known = ["scopeId", "ip", "duid", "mac", "hostname", "description"]

function Reservation6Dialog({
  open,
  onOpenChange,
  reservation,
  scopes,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  reservation: Reservation6 | null
  scopes: Scope6[]
}) {
  const qc = useQueryClient()
  const [form, setForm] = React.useState<Required<Reservation6Input>>({ scopeId: "", ip: "", duid: "", mac: "", hostname: "", description: "" })
  const requestOpenChange = useDiscardGuard({ open, onOpenChange, value: form })
  const save = useMutation({
    mutationFn: (body: Reservation6Input) =>
      reservation
        ? api.put("/dhcp/v6/reservations/{id}", { params: { id: reservation.id }, body })
        : api.post("/dhcp/v6/reservations", { body }),
    meta: { silent: true },
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: qk.dhcp })
      toast.success(t("{ip} est maintenant réservée", { ip: r.ip }))
      onOpenChange(false)
    },
  })
  React.useEffect(() => {
    if (!open) return
    const r = reservation
    setForm({
      scopeId: r?.scopeId ?? (scopes.length === 1 ? scopes[0].id : ""),
      ip: r?.ip ?? "",
      duid: r?.duid ?? "",
      mac: r?.mac ?? "",
      hostname: r?.hostname ?? "",
      description: r?.description ?? "",
    })
    save.reset()
    // Reset only when the dialog opens.
  }, [open])
  const scope = scopes.find((s) => s.id === form.scopeId)
  const err = (k: string) => fieldError(save.error, k)
  const text = (k: "ip" | "duid" | "mac" | "hostname", placeholder: string) => (
    <Input
      id={`r6-${k}`}
      className={k === "hostname" ? undefined : "font-mono"}
      autoCapitalize="none"
      spellCheck={false}
      value={form[k]}
      placeholder={placeholder}
      onChange={(e) => setForm({ ...form, [k]: e.target.value })}
    />
  )
  return (
    <Dialog open={open} onOpenChange={requestOpenChange}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-lg">
        <form
          className="space-y-4"
          noValidate
          onSubmit={(e) => {
            e.preventDefault()
            save.mutate(form)
          }}
        >
          <DialogHeader>
            <DialogTitle>{reservation ? t("Modifier la réservation IPv6") : t("Nouvelle réservation IPv6")}</DialogTitle>
            <DialogDescription>{t("L'appareil est reconnu par son DUID ou par son adresse MAC.")}</DialogDescription>
          </DialogHeader>
          <Field label={t("Étendue")} htmlFor="r6-scope" error={err("scopeId")}>
            <Select value={form.scopeId} onValueChange={(v) => setForm({ ...form, scopeId: v })}>
              <SelectTrigger id="r6-scope" className="w-full">
                <SelectValue placeholder={t("Choisir une étendue")} />
              </SelectTrigger>
              <SelectContent>
                {scopes.map((s) => (
                  <SelectItem key={s.id} value={s.id}>
                    {s.name} <span className="font-mono text-xs text-muted-foreground">{s.network}</span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          <Field label={t("Adresse IPv6")} htmlFor="r6-ip" error={err("ip")} help={scope && t("Dans {n}. Elle peut être hors de la plage.", { n: scope.network })}>
            {text("ip", "fd12:3456:789a:20::50")}
          </Field>
          <Field label="DUID" htmlFor="r6-duid" error={err("duid")} help={t("En hexadécimal, visible dans les baux IPv6 et les journaux DHCP.")}>
            {text("duid", "00:01:00:01:2a:…")}
          </Field>
          <Field
            label={t("Adresse MAC (facultatif avec un DUID)")}
            htmlFor="r6-mac"
            error={err("mac")}
            help={t("Connue seulement si elle est dans le DUID, donnée par le relais, ou vue sur le réseau de ce serveur.")}
          >
            {text("mac", "aa:bb:cc:dd:ee:ff")}
          </Field>
          <Field label={t("Nom d'hôte (facultatif)")} htmlFor="r6-hostname" error={err("hostname")}>
            {text("hostname", "imprimante-rdc")}
          </Field>
          <Field label={t("Description (facultatif)")} htmlFor="r6-desc" error={err("description")}>
            <Textarea id="r6-desc" rows={2} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
          </Field>
          <FormError message={formError(save.error, known)} />
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => requestOpenChange(false)}>
              {t("Annuler")}
            </Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />}
              {reservation ? t("Enregistrer") : t("Réserver")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
