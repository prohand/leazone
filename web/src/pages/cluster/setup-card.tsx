import * as React from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { CircleCheck, KeyRound, Loader2, LogOut, Network, Pencil, Power, SlidersHorizontal, TriangleAlert } from "lucide-react"
import { api } from "@/api/client"
import { clusterSetupQuery, qk } from "@/api/queries"
import type { ClusterCredentials, ClusterSetup, ClusterSetupRequest } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { CopyButton } from "@/components/copy-button"
import { Field, LoadError } from "@/components/form-field"
import { RestartOverlay } from "@/components/restart-wait"
import { BlockSpinner } from "@/components/spinner"
import { useDiscardGuard, useUnsavedChanges } from "@/components/unsaved-changes"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { fieldError, toastError } from "@/lib/errors"
import { netContains, parseNet4 } from "@/lib/dhcp"
import { t } from "@/lib/i18n"
import { hostPort } from "@/lib/net"
import { witnessOf, witnessValue, type WitnessKind } from "@/lib/witness"

type Form = {
  nodeName: string
  address: string
  peer: string
  witnessKind: WitnessKind
  witnessIp: string
  vip: string
  preferredRole: "primary" | "secondary"
}

function toRequest(f: Form): ClusterSetupRequest {
  return {
    nodeName: f.nodeName.trim(),
    address: f.address,
    peer: f.peer.trim(),
    witness: witnessValue(f.witnessKind, f.witnessIp),
    vip: f.vip.trim(),
    preferredRole: f.preferredRole,
  }
}

/** Card of a single node: create a cluster from the interface. */
export function CreateClusterCard() {
  const qc = useQueryClient()
  const info = useQuery(clusterSetupQuery)
  const [cred, setCred] = React.useState<ClusterCredentials | null>(null)

  if (info.isPending) return <BlockSpinner />
  if (info.isLoadingError) return <LoadError error={info.error} onRetry={() => void info.refetch()} retrying={info.isFetching} />
  const setup = info.data
  if (setup.pending) return <PendingClusterCard />

  return (
    <>
      <Card data-testid="cluster-create">
        <CardHeader className="flex flex-row items-start gap-4">
          <div className="flex size-10 shrink-0 items-center justify-center rounded-full border bg-muted/50">
            <Network className="size-5 text-muted-foreground" />
          </div>
          <div className="space-y-1.5">
            <CardTitle>{t("Créer un cluster")}</CardTitle>
            <CardDescription>
              {t("Avec deux serveurs (et de préférence un témoin), le DNS et le DHCP continuent de fonctionner si un serveur tombe. La configuration est copiée automatiquement d'un serveur à l'autre.")}
            </CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          {setup.fixedBy ? (
            <Alert>
              <TriangleAlert />
              <AlertTitle>{t("Réglé par le compose")}</AlertTitle>
              <AlertDescription>
                <code>{setup.fixedBy}</code> {t("est défini : retirez les variables")} <code>LEAZONE_CLUSTER_*</code>,{" "}
                <code>LEAZONE_NODE_NAME</code>, <code>LEAZONE_WITNESS</code> {t("et")} <code>LEAZONE_VIP*</code>{" "}
                {t("du compose pour gérer la haute disponibilité ici.")}
              </AlertDescription>
            </Alert>
          ) : (
            <>
              <ol className="mb-6 list-decimal space-y-1 pl-5 text-sm text-muted-foreground">
                <li>{t("Installez Leazone sur le second serveur, sans créer de compte.")}</li>
                <li>{t("Remplissez ce formulaire : Leazone donne le code d'adhésion et la clé du témoin.")}</li>
                <li>{t("Démarrez le témoin, puis activez le cluster sur ce serveur (redémarrage).")}</li>
                <li>
                  {t("Sur la page de premier démarrage du second serveur, choisissez")} <strong>{t("Rejoindre un cluster")}</strong>{" "}
                  {t("et collez le code.")}
                </li>
              </ol>
              <ClusterForm
                setup={setup}
                submitLabel={t("Créer le cluster")}
                onSubmit={async (req) => {
                  setCred(await api.post("/cluster/setup", { body: req }))
                }}
              />
            </>
          )}
        </CardContent>
      </Card>
      <CredentialsDialog
        cred={cred}
        intro={t("Le cluster est prêt mais pas encore actif. Démarrez d'abord le témoin, puis activez le cluster sur ce serveur.")}
        onClose={() => {
          setCred(null)
          void qc.invalidateQueries({ queryKey: qk.clusterSetup })
        }}
      />
    </>
  )
}

/** A cluster was created: start the witness, then restart this node. */
function PendingClusterCard() {
  const [cred, setCred] = React.useState<ClusterCredentials | null>(null)
  const [confirm, setConfirm] = React.useState<"activate" | "cancel" | null>(null)
  const [restarting, setRestarting] = React.useState(false)
  const [loading, setLoading] = React.useState(false)

  const showCodes = async () => {
    setLoading(true)
    try {
      setCred(await api.get("/cluster/credentials"))
    } catch (e) {
      toastError(e)
    } finally {
      setLoading(false)
    }
  }

  return (
    <>
      <Card data-testid="cluster-pending">
        <CardHeader>
          <CardTitle icon={CircleCheck}>{t("Cluster prêt, pas encore actif")}</CardTitle>
          <CardDescription>{t("Il démarre au prochain redémarrage de ce serveur.")}</CardDescription>
        </CardHeader>
        <CardContent>
          <ol className="list-decimal space-y-2 pl-5 text-sm">
            <li>{t("Démarrez le témoin avec sa clé (s'il y en a un, avec un conteneur).")}</li>
            <li>
              {t("Activez le cluster : ce serveur redémarre. Tant que le témoin ne répond pas, il reste isolé : configuration en lecture seule et pas de nouvelle adresse DHCP.")}
            </li>
            <li>
              {t("Sur le second serveur : page de premier démarrage >")} <strong>{t("Rejoindre un cluster")}</strong>
              {t(", avec le code d'adhésion.")}
            </li>
          </ol>
        </CardContent>
        <CardFooter className="flex-wrap justify-end gap-2">
          <Button variant="outline" onClick={() => setConfirm("cancel")}>
            {t("Annuler le cluster")}
          </Button>
          <Button variant="outline" onClick={showCodes} disabled={loading}>
            {loading ? <Loader2 className="animate-spin" /> : <KeyRound />} {t("Code d'adhésion et clé du témoin")}
          </Button>
          <Button onClick={() => setConfirm("activate")}>
            <Power /> {t("Activer le cluster")}
          </Button>
        </CardFooter>
      </Card>
      <ConfirmDialog
        open={confirm === "activate"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={t("Activer le cluster ?")}
        description={t("Leazone redémarre en mode cluster (quelques secondes de coupure DNS et DHCP). Le témoin doit déjà tourner.")}
        confirmLabel={t("Activer et redémarrer")}
        onConfirm={async () => {
          try {
            await api.post("/system/restart")
          } catch (e) {
            toastError(e)
            throw e
          }
          setRestarting(true)
        }}
      />
      <ConfirmDialog
        open={confirm === "cancel"}
        onOpenChange={(o) => !o && setConfirm(null)}
        destructive
        title={t("Annuler le cluster ?")}
        description={t("Les réglages du cluster sont effacés. Ce serveur reste un nœud seul. Le code d'adhésion déjà donné ne servira plus.")}
        confirmLabel={t("Annuler le cluster")}
        onConfirm={async () => {
          try {
            await api.delete("/cluster/setup")
          } catch (e) {
            toastError(e)
            throw e
          }
          setRestarting(true)
        }}
      />
      <CredentialsDialog cred={cred} intro={t("Pour le témoin et le second serveur.")} onClose={() => setCred(null)} />
      {restarting && <RestartOverlay />}
    </>
  )
}

/** The virtual IP as typed: without its prefix when the server finds the same one by itself (the one of the network). */
export function shownVip(vip: string | undefined, addresses: { prefix?: string }[] | undefined): string {
  if (!vip) return ""
  const [ip, bits] = vip.split("/")
  const net = (addresses ?? []).map((a) => parseNet4(a.prefix ?? "")).find((n) => netContains(n, ip))
  return net && String(net.prefix) === bits ? ip : vip
}

function ClusterForm({
  setup,
  initial,
  submitLabel,
  onSubmit,
  onChange,
  onCancel,
}: {
  setup: ClusterSetup
  initial?: Form
  submitLabel: string
  onSubmit: (req: ClusterSetupRequest) => Promise<void>
  /** In a dialog: what was typed, for the dialog to ask before it closes. On the page, the form asks itself. */
  onChange?: (form: Form) => void
  onCancel?: () => void
}) {
  const addrs = setup.addresses ?? []
  const [start] = React.useState<Form>(
    () =>
      initial ?? {
        nodeName: setup.hostname || "",
        address: addrs[0]?.ip ?? "",
        peer: "",
        witnessKind: "container",
        witnessIp: "",
        vip: "",
        preferredRole: "primary",
      },
  )
  const [form, setForm] = React.useState(start)
  const [sent, setSent] = React.useState(false)
  useUnsavedChanges(!onChange && !sent && JSON.stringify(form) !== JSON.stringify(start))
  const [errors, setErrors] = React.useState<Record<string, string>>({})
  const [busy, setBusy] = React.useState(false)
  const set = <K extends keyof Form>(k: K, v: Form[K]) => {
    const next = { ...form, [k]: v }
    setForm(next)
    setSent(false)
    onChange?.(next)
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    const errs: Record<string, string> = {}
    if (!form.address) errs.address = t("Choisissez l'adresse de ce serveur.")
    if (!form.peer.trim()) errs.peer = t("Indiquez l'adresse IP du second serveur.")
    if (form.witnessKind !== "none" && !form.witnessIp.trim()) errs.witness = t("Indiquez l'adresse IP.")
    setErrors(errs)
    if (Object.keys(errs).length) return
    setBusy(true)
    try {
      await onSubmit(toRequest(form))
      setSent(true)
    } catch (err) {
      const f = (k: string) => fieldError(err, k) ?? ""
      setErrors({
        nodeName: f("nodeName"),
        address: f("address"),
        peer: f("peer"),
        witness: f("witness"),
        vip: f("vip"),
        preferredRole: f("preferredRole"),
      })
      toastError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} noValidate className="space-y-6">
      <div className="grid gap-6 md:grid-cols-2">
        <Field label={t("Nom de ce serveur")} htmlFor="cl-name" help={t("Affiché dans la page Cluster.")} error={errors.nodeName || undefined}>
          <Input id="cl-name" spellCheck={false} value={form.nodeName} onChange={(e) => set("nodeName", e.target.value)} />
        </Field>
        <Field
          label={t("Adresse de ce serveur")}
          help={t("Les deux serveurs se parlent sur le port TCP 7443 de cette adresse.")}
          error={errors.address || undefined}
        >
          <Select value={form.address} onValueChange={(v) => set("address", v)}>
            <SelectTrigger className="w-full" aria-label={t("Adresse de ce serveur")}>
              <SelectValue placeholder={t("Choisir…")} />
            </SelectTrigger>
            <SelectContent>
              {addrs.map((a) => (
                <SelectItem key={a.ip} value={a.ip}>
                  {a.ip} ({a.interface})
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
        <Field label={t("Adresse IP du second serveur")} htmlFor="cl-peer" error={errors.peer || undefined}>
          <Input id="cl-peer" placeholder="192.168.1.3" spellCheck={false} value={form.peer} onChange={(e) => set("peer", e.target.value)} />
        </Field>
        <Field
          label={t("IP virtuelle (facultatif)")}
          htmlFor="cl-vip"
          help={
            setup.netAdmin
              ? t("Une adresse libre portée par le serveur primaire : les clients gardent la même IP de DNS après une bascule.")
              : t("Demande la capability NET_ADMIN : ajoutez « - NET_ADMIN » sous cap_add dans le compose des deux serveurs.")
          }
          error={errors.vip || undefined}
        >
          <Input id="cl-vip" placeholder="192.168.1.10" spellCheck={false} value={form.vip} onChange={(e) => set("vip", e.target.value)} />
        </Field>
      </div>

      <Field label={t("Témoin")} error={errors.witness || undefined}>
        <div className="space-y-3">
          <RadioGroup value={form.witnessKind} onValueChange={(v) => set("witnessKind", v as WitnessKind)}>
            <Choice value="container" id="w-container" label={t("Conteneur témoin sur une 3e machine (conseillé)")} help={t("Petite VM, NAS, Raspberry Pi. Évite d'avoir deux primaires en même temps.")} />
            <Choice value="ping" id="w-ping" label={t("Sans 3e machine : lien entre les deux serveurs + ping d'adresses toujours présentes")} help={t("Les serveurs se surveillent entre eux. 1 à 3 adresses (passerelle, switch, NAS…) : un serveur dont aucune ne répond se met de côté. Limite : si seul le lien entre les deux serveurs coupe, les deux peuvent devenir primaires (le DHCP reste sûr, les modifications faites des deux côtés deviennent des conflits).")} />
            <Choice value="none" id="w-none" label={t("Pas de témoin")} help={t("Déconseillé : en cas de coupure entre les deux serveurs, la bascule n'est pas automatique.")} />
          </RadioGroup>
          {form.witnessKind !== "none" && (
            <Input
              aria-label={form.witnessKind === "ping" ? t("Adresses IP à pinguer") : t("Adresse IP du témoin")}
              className="max-w-md"
              placeholder={form.witnessKind === "ping" ? "192.168.1.1, 192.168.1.254" : "192.168.1.4"}
              spellCheck={false}
              value={form.witnessIp}
              onChange={(e) => set("witnessIp", e.target.value)}
            />
          )}
        </div>
      </Field>

      {initial && (
        <Field label={t("Rôle de départ")} help={t("Le nœud qui devient primaire quand les deux démarrent ensemble.")} error={errors.preferredRole || undefined}>
          <RadioGroup value={form.preferredRole} onValueChange={(v) => set("preferredRole", v as Form["preferredRole"])} className="flex gap-6">
            <Choice value="primary" id="r-primary" label={t("Primaire")} />
            <Choice value="secondary" id="r-secondary" label={t("Secondaire")} />
          </RadioGroup>
        </Field>
      )}

      <div className="flex justify-end gap-2">
        {onCancel && (
          <Button type="button" variant="outline" onClick={onCancel} disabled={busy}>
            {t("Annuler")}
          </Button>
        )}
        <Button type="submit" disabled={busy}>
          {busy && <Loader2 className="animate-spin" />}
          {submitLabel}
        </Button>
      </div>
    </form>
  )
}

function Choice({ value, id, label, help }: { value: string; id: string; label: string; help?: string }) {
  return (
    <div className="flex items-start gap-3">
      <RadioGroupItem value={value} id={id} className="mt-0.5" />
      <Label htmlFor={id} className="flex flex-col items-start gap-0.5 font-normal">
        <span className="font-medium">{label}</span>
        {help && <span className="text-xs text-muted-foreground">{help}</span>}
      </Label>
    </div>
  )
}

function Secret({ label, value }: { label: string; value: string }) {
  return (
    <div className="space-y-1.5">
      <div className="text-sm font-medium">{label}</div>
      <div className="flex items-start gap-2">
        <code className="max-h-28 flex-1 overflow-y-auto rounded-md border bg-muted/40 px-3 py-2 font-mono text-xs break-all select-all">
          {value}
        </code>
        <CopyButton value={value} iconOnly />
      </div>
    </div>
  )
}

/** Join code of the second node and witness key, with the next steps. */
function CredentialsDialog({ cred, intro, onClose }: { cred: ClusterCredentials | null; intro: string; onClose: () => void }) {
  // Readable by the user of the container only (uid 1000, see compose/witness.yml).
  const witnessCmd = cred
    ? `(umask 077; mkdir -p compose/secrets; rm -f compose/secrets/witness_key; echo '${cred.witnessKey}' > compose/secrets/witness_key)\nchown 1000 compose/secrets/witness_key 2>/dev/null || sudo chown 1000 compose/secrets/witness_key\ndocker compose -f compose/witness.yml up -d --force-recreate`
    : ""
  return (
    <Dialog open={!!cred}>
      <DialogContent
        showCloseButton={false}
        onEscapeKeyDown={(e) => e.preventDefault()}
        onInteractOutside={(e) => e.preventDefault()}
        className="sm:max-w-2xl"
      >
        <DialogHeader>
          <DialogTitle>{t("Code d'adhésion du second serveur")}</DialogTitle>
          <DialogDescription>{intro}</DialogDescription>
        </DialogHeader>
        {cred && (
          <div className="space-y-5">
            <Secret label={t("Témoin (conteneur) : sur sa machine, dans le dossier leazone")} value={witnessCmd} />
            <Secret label={t("Second serveur ({ip}) : page de premier démarrage > Rejoindre un cluster", { ip: cred.peer })} value={cred.joinCode} />
            <p className="flex items-start gap-2 text-sm text-muted-foreground">
              <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warning" />
              {t("Ce code contient la clé du cluster : ne le partagez pas. Vous pourrez l'afficher de nouveau depuis la page Cluster.")}
            </p>
          </div>
        )}
        <DialogFooter>
          <Button onClick={onClose}>{t("J'ai copié")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** High availability setup of a cluster node (admin): show the codes, change, leave. */
export function ClusterSetupCard() {
  const info = useQuery(clusterSetupQuery)
  const [cred, setCred] = React.useState<ClusterCredentials | null>(null)
  const [editing, setEditing] = React.useState(false)
  const [confirmLeave, setConfirmLeave] = React.useState(false)
  const [restarting, setRestarting] = React.useState(false)
  const [loading, setLoading] = React.useState(false)

  const s = info.data?.settings
  const initial: Form | undefined = s
    ? {
        nodeName: s.nodeName,
        address: s.address,
        peer: s.peer,
        witnessKind: witnessOf(s.witness).kind,
        witnessIp: witnessOf(s.witness).ip,
        vip: shownVip(s.vip, info.data?.addresses),
        preferredRole: s.preferredRole,
      }
    : undefined
  const [edited, setEdited] = React.useState<Form | null>(null)
  const closeEditing = (o: boolean) => {
    setEdited(null)
    setEditing(o)
  }
  const requestEditing = useDiscardGuard({
    open: editing,
    onOpenChange: closeEditing,
    dirty: !!edited && JSON.stringify(edited) !== JSON.stringify(initial),
  })

  if (!info.data) return null
  const setup = info.data

  const showCodes = async () => {
    setLoading(true)
    try {
      setCred(await api.get("/cluster/credentials"))
    } catch (e) {
      toastError(e)
    } finally {
      setLoading(false)
    }
  }

  return (
    <>
      <Card data-testid="cluster-setup">
        <CardHeader>
          <CardTitle icon={SlidersHorizontal}>{t("Réglages de ce nœud")}</CardTitle>
          <CardDescription>
            {setup.mode === "env" ? (
              <>
                {t("Réglés par le compose")} (<code>{setup.fixedBy}</code>){t(" : modifiables seulement à cet endroit.")}
              </>
            ) : (
              t("Adresses, témoin et IP virtuelle de ce serveur. Une modification redémarre Leazone sur ce nœud.")
            )}
          </CardDescription>
        </CardHeader>
        {s && (
          <CardContent>
            <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
              <dt className="text-muted-foreground">{t("Ce serveur")}</dt>
              <dd className="font-mono">
                {hostPort(s.address, s.port)}
              </dd>
              <dt className="text-muted-foreground">{t("Autre serveur")}</dt>
              <dd className="font-mono">
                {hostPort(s.peer, s.port)}
              </dd>
              <dt className="text-muted-foreground">{t("Témoin")}</dt>
              <dd className="font-mono">{s.witness || t("aucun")}</dd>
              <dt className="text-muted-foreground">{t("IP virtuelle")}</dt>
              <dd className="font-mono">{s.vip ? `${s.vip} (${s.vipInterface})` : t("aucune")}</dd>
            </dl>
          </CardContent>
        )}
        <CardFooter className="flex-wrap justify-end gap-2">
          <Button variant="outline" onClick={showCodes} disabled={loading}>
            {loading ? <Loader2 className="animate-spin" /> : <KeyRound />} {t("Code d'adhésion et clé du témoin")}
          </Button>
          {setup.mode === "ui" && (
            <>
              <Button variant="outline" onClick={() => setEditing(true)}>
                <Pencil /> {t("Modifier")}
              </Button>
              <Button variant="outline" className="text-destructive" onClick={() => setConfirmLeave(true)}>
                <LogOut /> {t("Quitter le cluster")}
              </Button>
            </>
          )}
        </CardFooter>
      </Card>

      <Dialog open={editing} onOpenChange={requestEditing}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>{t("Modifier la haute disponibilité de ce nœud")}</DialogTitle>
            <DialogDescription>
              {t("Faites le même changement sur l'autre nœud (témoin, IP virtuelle, adresses). La clé du cluster ne change pas.")}
            </DialogDescription>
          </DialogHeader>
          {initial && (
            <ClusterForm
              setup={setup}
              initial={initial}
              submitLabel={t("Enregistrer et redémarrer")}
              onChange={setEdited}
              onCancel={() => requestEditing(false)}
              onSubmit={async (req) => {
                await api.put("/cluster/setup", { body: req })
                closeEditing(false)
                setRestarting(true)
              }}
            />
          )}
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={confirmLeave}
        onOpenChange={setConfirmLeave}
        destructive
        title={t("Quitter le cluster ?")}
        description={t("Ce serveur redevient un nœud seul et garde sa configuration actuelle. L'autre nœud le verra comme arrêté : faites-lui quitter le cluster aussi, ou installez un nouveau second serveur.")}
        confirmLabel={t("Quitter le cluster")}
        onConfirm={async () => {
          try {
            await api.delete("/cluster/setup")
          } catch (e) {
            toastError(e)
            throw e
          }
          setRestarting(true)
        }}
      />
      <CredentialsDialog
        cred={cred}
        intro={t("Pour réinstaller le second serveur ou le témoin.")}
        onClose={() => setCred(null)}
      />
      {restarting && <RestartOverlay />}
    </>
  )
}
