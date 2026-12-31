import * as React from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { KeyRound, Loader2, TriangleAlert } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { ClusterView } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import { Label } from "@/components/ui/label"
import { formatDateTime } from "@/lib/format"
import { t } from "@/lib/i18n"
import { serverText } from "@/lib/server-text"

/** Change of the cluster key, led by the primary (admin). */
export function ClusterKeyCard({ view }: { view: ClusterView }) {
  const qc = useQueryClient()
  const [open, setOpen] = React.useState(false)
  const [cancel, setCancel] = React.useState(false)
  const [without, setWithout] = React.useState({ peer: false, witness: false })

  const onView = (v: ClusterView | undefined) => {
    if (v) qc.setQueryData(qk.cluster, v)
    void qc.invalidateQueries({ queryKey: qk.cluster })
  }
  const change = useMutation({
    mutationFn: () => api.post("/cluster/key", { body: { withoutPeer: without.peer, withoutWitness: without.witness } }),
    onSuccess: (v) => {
      onView(v)
      toast.success(t("Changement de la clé lancé."))
    },
  })
  const abort = useMutation({
    mutationFn: () => api.delete("/cluster/key"),
    onSuccess: (v) => {
      onView(v)
      toast.success(t("Changement de la clé annulé : l'ancienne clé reste en service."))
    },
  })

  const key = view.key
  if (!key) return null
  const isPrimary = view.role === "primary"
  const running = !!key.phase
  const other = (view.nodes ?? []).find((n) => !n.self)
  const container = view.witness?.mode === "container"
  // Offered only when the member cannot take part: left out, it must be
  // installed again.
  const askPeer = !other?.online && !key.withoutPeer
  const askWitness = container && !key.withoutWitness && (!view.witness?.reachable || view.witness.protected === false || !!key.waiting)
  const ask = () => {
    setWithout({ peer: false, witness: false })
    setOpen(true)
  }

  return (
    <Card data-testid="cluster-key">
      <CardHeader>
        <CardTitle icon={KeyRound}>
          {t("Clé du cluster")}
        </CardTitle>
        <CardDescription>
          {key.fixed
            ? t("Réglée par l'environnement (LEAZONE_CLUSTER_KEY_FILE) : elle se change à la main, voir le README.")
            : t("Elle prouve aux nœuds et au témoin qu'ils font partie du même cluster. Changez-la si quelqu'un a pu la voir, ou si une des machines est perdue ou volée.")}
        </CardDescription>
      </CardHeader>
      {key.fixed && key.p384 === false && (
        <CardContent>
          <OldKey>{t("Créez une nouvelle clé avec « leazone cluster gen-key » pour passer à P-384, voir le README.")}</OldKey>
        </CardContent>
      )}
      {!key.fixed && (
        <CardContent className="space-y-4">
          {!running && key.p384 === false && (
            <OldKey>{t("Changez-la pour passer à P-384 : les deux nœuds et le témoin doivent d'abord être à jour.")}</OldKey>
          )}
          {running ? (
            <div className="space-y-2 rounded-md border px-3 py-2 text-sm" role="status" data-testid="key-running">
              <p className="flex items-center gap-2 font-medium">
                <Loader2 className="size-4 animate-spin" aria-hidden />
                {key.phase === "prepared" ? t("Étape 1 sur 2 : envoi de la nouvelle clé") : t("Étape 2 sur 2 : la nouvelle clé remplace l'ancienne")}
              </p>
              <p className="text-muted-foreground">
                {t("Commencé le {d}. Tant que ce n'est pas fini, l'ancienne clé marche encore.", { d: formatDateTime(key.startedAt) })}
              </p>
              {key.withoutPeer && <p>{t("Sans l'autre nœud : il faudra le réinstaller.")}</p>}
              {key.withoutWitness && <p>{t("Sans le témoin : il faudra lui donner la nouvelle clé à la main.")}</p>}
              {key.waiting && (
                <p className="flex items-start gap-1.5 text-warning">
                  <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
                  <span className="min-w-0 break-words">{t("En attente : {m}", { m: serverText(key.waiting) })}</span>
                </p>
              )}
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">
              {key.changedAt ? t("Changée le {d}.", { d: formatDateTime(key.changedAt) }) : t("Jamais changée depuis la création du cluster.")}
            </p>
          )}
          {!running && key.witnessFileOld && (
            <div className="space-y-1 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm text-warning" data-testid="key-witness-file">
              <p className="font-medium">{t("À faire : mettre la nouvelle clé dans le fichier du témoin.")}</p>
              <p>
                {t("Le témoin a bien reçu la nouvelle clé et l'utilise. Mais son fichier contient encore l'ancienne : si ses données sont effacées, il ne marchera plus. Refaites sur sa machine les commandes affichées par « Code d'adhésion et clé du témoin ».")}
              </p>
            </div>
          )}
          {!isPrimary && <p className="text-sm text-muted-foreground">{t("À faire sur le nœud primaire.")}</p>}
          <div className="flex flex-wrap gap-2">
            {!running && (
              <Button variant="outline" onClick={ask} disabled={!isPrimary}>
                {t("Changer la clé")}
              </Button>
            )}
            {running && (askPeer || askWitness) && (
              <Button variant="outline" onClick={ask} disabled={!isPrimary}>
                {t("Continuer sans…")}
              </Button>
            )}
            {key.phase === "prepared" && (
              <Button variant="outline" onClick={() => setCancel(true)} disabled={!isPrimary}>
                {t("Annuler le changement")}
              </Button>
            )}
          </div>
        </CardContent>
      )}

      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        destructive={without.peer || without.witness}
        disabled={running && !without.peer && !without.witness}
        title={running ? t("Continuer sans un des membres ?") : t("Changer la clé du cluster ?")}
        description={
          <span className="block space-y-3">
            {!running && (
              <span className="block">
                {t("Leazone crée une nouvelle clé et l'envoie lui-même à l'autre nœud et au témoin. DNS, DHCP et rôle de primaire ne sont pas coupés. L'ancienne clé est refusée à la fin, et l'ancien code d'adhésion ne marche plus.")}
              </span>
            )}
            {askPeer && (
              <Choice
                id="key-without-peer"
                checked={without.peer}
                onChange={(peer) => setWithout((w) => ({ ...w, peer }))}
                label={t("Sans l'autre nœud (perdu ou volé)")}
                help={t("Il ne reçoit pas la nouvelle clé et ne pourra plus revenir dans le cluster. Pour le remplacer, installez un serveur vide avec le nouveau code d'adhésion.")}
              />
            )}
            {askWitness && (
              <Choice
                id="key-without-witness"
                checked={without.witness}
                onChange={(witness) => setWithout((w) => ({ ...w, witness }))}
                label={t("Sans le témoin (perdu, ou trop ancien)")}
                help={t("Jusqu'à ce que vous lui donniez la nouvelle clé à la main, il n'y a plus d'arbitre : si un nœud tombe, l'autre ne peut pas être primaire.")}
              />
            )}
          </span>
        }
        confirmLabel={running ? t("Continuer") : t("Changer la clé")}
        onConfirm={() => change.mutateAsync()}
      />
      <ConfirmDialog
        open={cancel}
        onOpenChange={setCancel}
        title={t("Annuler le changement de clé ?")}
        description={t("L'ancienne clé reste en service et la nouvelle est oubliée partout.")}
        confirmLabel={t("Annuler le changement")}
        onConfirm={() => abort.mutateAsync()}
      />
    </Card>
  )
}

function OldKey({ children }: { children: React.ReactNode }) {
  return (
    <div className="space-y-1 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm text-warning" data-testid="key-old">
      <p className="font-medium">{t("Cette clé utilise encore des signatures à 256 bits (Ed25519).")}</p>
      <p>{children}</p>
    </div>
  )
}

function Choice({ id, checked, onChange, label, help }: { id: string; checked: boolean; onChange: (v: boolean) => void; label: string; help: string }) {
  return (
    <span className="flex items-start gap-3">
      <Checkbox id={id} className="mt-0.5" checked={checked} onCheckedChange={(v) => onChange(v === true)} />
      <Label htmlFor={id} className="flex flex-col items-start gap-0.5 font-normal text-foreground">
        <span className="font-medium">{label}</span>
        <span className="text-xs text-muted-foreground">{help}</span>
      </Label>
    </span>
  )
}
