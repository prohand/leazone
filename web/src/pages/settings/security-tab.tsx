import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Loader2, ShieldCheck, TriangleAlert } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { SecuritySettings } from "@/api/types"
import { Field, LoadError } from "@/components/form-field"
import { BlockSpinner } from "@/components/spinner"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Textarea } from "@/components/ui/textarea"
import { useUnsavedChanges } from "@/components/unsaved-changes"
import { fieldError, toastError } from "@/lib/errors"
import { t } from "@/lib/i18n"
import { isIPOrCidr } from "@/lib/net"
import { useSyncedForm } from "@/lib/synced-form"

type Form = {
  mfaRequiredFor: NonNullable<SecuritySettings["mfaRequiredFor"]>
  mfaMethods: NonNullable<SecuritySettings["mfaMethods"]>
  sessionMaxHours: string
  sessionIdleMinutes: string
  networks: string
  webauthnRpId: string
  webauthnOrigins: string
  auditRetentionDays: string
}

function toForm(s: SecuritySettings): Form {
  return {
    mfaRequiredFor: s.mfaRequiredFor ?? "all",
    mfaMethods: s.mfaMethods ?? "passkey_or_totp",
    sessionMaxHours: String(s.sessionMaxHours ?? 12),
    sessionIdleMinutes: String(s.sessionIdleMinutes ?? 30),
    networks: (s.uiAllowedNetworks ?? []).join("\n"),
    webauthnRpId: s.webauthnRpId ?? "",
    webauthnOrigins: (s.webauthnOrigins ?? []).join("\n"),
    auditRetentionDays: String(s.auditRetentionDays || 365),
  }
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

export function SecurityTab() {
  const qc = useQueryClient()
  const settings = useQuery({ queryKey: qk.securitySettings, queryFn: () => api.get("/settings/security") })
  const [form, setForm] = useSyncedForm<Form>(settings.data && toForm(settings.data))
  const [errors, setErrors] = React.useState<Record<string, string>>({})

  const save = useMutation({
    mutationFn: (body: SecuritySettings) => api.put("/settings/security", { body }),
    meta: { silent: true },
    onSuccess: (s) => {
      qc.setQueryData(qk.securitySettings, s)
      setForm(toForm(s))
      void qc.invalidateQueries({ queryKey: qk.systemInfo })
      // The accepted MFA methods change what /me offers (totpAllowed).
      void qc.invalidateQueries({ queryKey: qk.me, exact: true })
      toast.success(t("Paramètres de sécurité enregistrés."))
    },
    onError: (e) => {
      setErrors({
        mfaMethods: fieldError(e, "mfaMethods") ?? "",
        sessionMaxHours: fieldError(e, "sessionMaxHours") ?? "",
        sessionIdleMinutes: fieldError(e, "sessionIdleMinutes") ?? "",
        networks: fieldError(e, "uiAllowedNetworks") ?? "",
        webauthnRpId: fieldError(e, "webauthnRpId") ?? "",
        webauthnOrigins: fieldError(e, "webauthnOrigins") ?? "",
        auditRetentionDays: fieldError(e, "auditRetentionDays") ?? "",
      })
      toastError(e)
    },
  })

  // Save / Cancel only make sense once something changed; leaving the page then asks first.
  const dirty = !!settings.data && !!form && JSON.stringify(form) !== JSON.stringify(toForm(settings.data))
  useUnsavedChanges(dirty)

  if (settings.isPending || !form) return settings.isError ? <LoadError error={settings.error} onRetry={() => void settings.refetch()} retrying={settings.isFetching} /> : <BlockSpinner />

  const set = <K extends keyof Form>(k: K, v: Form[K]) => setForm({ ...form, [k]: v })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const errs: Record<string, string> = {}
    const maxH = Number(form.sessionMaxHours)
    const idle = Number(form.sessionIdleMinutes)
    if (!Number.isInteger(maxH) || maxH < 1 || maxH > 720) errs.sessionMaxHours = t("Entre 1 et 720 heures.")
    if (!Number.isInteger(idle) || idle < 5 || idle > 1440) errs.sessionIdleMinutes = t("Entre 5 et 1440 minutes.")
    const retention = Number(form.auditRetentionDays)
    if (!Number.isInteger(retention) || retention < 30 || retention > 3650) errs.auditRetentionDays = t("Entre 30 et 3650 jours.")
    const networks = form.networks
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
    // Same rule as the server (ParsePrefixOrAddr): a network or a single address.
    const bad = networks.filter((n) => !isIPOrCidr(n))
    if (bad.length) errs.networks = t("Réseau non valide : {list} (format attendu : 192.168.1.0/24 ou 192.168.1.10).", { list: bad.join(", ") })
    setErrors(errs)
    if (Object.keys(errs).length) return
    save.mutate({
      mfaRequiredFor: form.mfaRequiredFor,
      mfaMethods: form.mfaMethods,
      sessionMaxHours: maxH,
      sessionIdleMinutes: idle,
      uiAllowedNetworks: networks,
      webauthnRpId: form.webauthnRpId.trim(),
      webauthnOrigins: form.webauthnOrigins
        .split(/[\s,;]+/)
        .map((l) => l.trim())
        .filter(Boolean),
      auditRetentionDays: retention,
    })
  }

  const hasNetworks = form.networks.trim().length > 0

  return (
    // noValidate: no native (English) bubbles, the checks below show French messages.
    <form onSubmit={submit} noValidate>
      <Card>
        <CardHeader>
          <CardTitle icon={ShieldCheck}>{t("Sécurité")}</CardTitle>
          <CardDescription>{t("Double vérification, sessions et accès à l'interface.")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-8">
          <div className="grid gap-8 md:grid-cols-2">
            <Field label={t("MFA obligatoire pour")}>
              <RadioGroup value={form.mfaRequiredFor} onValueChange={(v) => set("mfaRequiredFor", v as Form["mfaRequiredFor"])}>
                <Choice value="all" id="mfa-all" label={t("Tous les comptes")} help={t("Conseillé.")} />
                <Choice value="admins" id="mfa-admins" label={t("Administrateurs seulement")} />
              </RadioGroup>
            </Field>
            <Field label={t("Méthodes autorisées")} error={errors.mfaMethods || undefined}>
              <RadioGroup value={form.mfaMethods} onValueChange={(v) => set("mfaMethods", v as Form["mfaMethods"])}>
                <Choice value="passkey" id="m-passkey" label={t("Passkey seulement")} help={t("Le plus sûr : résiste au hameçonnage.")} />
                <Choice value="passkey_or_totp" id="m-both" label={t("Passkey ou application TOTP")} />
              </RadioGroup>
            </Field>
          </div>

          <div className="grid gap-6 sm:grid-cols-2">
            <Field label={t("Durée maximale d'une session (heures)")} htmlFor="max-h" help={errors.sessionMaxHours ? undefined : t("Entre 1 et 720.")} error={errors.sessionMaxHours}>
              <Input id="max-h" type="number" inputMode="numeric" min={1} max={720} value={form.sessionMaxHours} onChange={(e) => set("sessionMaxHours", e.target.value)} />
            </Field>
            <Field label={t("Déconnexion après inactivité (minutes)")} htmlFor="idle" help={errors.sessionIdleMinutes ? undefined : t("Entre 5 et 1440.")} error={errors.sessionIdleMinutes}>
              <Input id="idle" type="number" inputMode="numeric" min={5} max={1440} value={form.sessionIdleMinutes} onChange={(e) => set("sessionIdleMinutes", e.target.value)} />
            </Field>
          </div>

          <Field
            label={t("Réseaux autorisés pour l'interface")}
            htmlFor="networks"
            help={t("Un réseau par ligne (ex. : 192.168.1.0/24 ou fd00::/8). Laissez vide pour tout autoriser.")}
            error={errors.networks}
          >
            <Textarea
              id="networks"
              rows={4}
              className="font-mono text-sm"
              spellCheck={false}
              placeholder={"192.168.1.0/24\n10.0.0.0/8"}
              value={form.networks}
              onChange={(e) => set("networks", e.target.value)}
            />
          </Field>
          {hasNetworks && (
            <Alert variant="destructive">
              <TriangleAlert />
              <AlertTitle>{t("Attention à ne pas vous bloquer")}</AlertTitle>
              <AlertDescription>
                {t("Si votre adresse IP actuelle n'est pas dans ces réseaux, vous perdrez l'accès à l'interface dès l'enregistrement. Derrière un proxy, vérifiez que le proxy est bien déclaré comme proxy de confiance.")}
              </AlertDescription>
            </Alert>
          )}

          <Field
            label={t("RP ID WebAuthn")}
            htmlFor="rpid"
            help={t("Nom de domaine utilisé par les passkeys (ex. : leazone.mondomaine.lan). Vide = nom d'hôte de l'URL publique. Un domaine parent (ex. : mondomaine.lan) exige l'adresse publique (onglet Général) ou la liste d'adresses ci-dessous. Le changer rend les passkeys existantes inutilisables : gardez un code de secours ou une application TOTP pour vous reconnecter, puis recréez votre passkey.")}
            error={errors.webauthnRpId}
          >
            <Input
              id="rpid"
              spellCheck={false}
              autoCapitalize="none"
              placeholder={t("leazone.mondomaine.lan")}
              value={form.webauthnRpId}
              onChange={(e) => set("webauthnRpId", e.target.value)}
            />
          </Field>

          <Field
            label={t("Adresses des passkeys (haute disponibilité)")}
            htmlFor="rp-origins"
            help={
              errors.webauthnOrigins
                ? undefined
                : t("Une adresse par ligne, toutes dans le domaine ci-dessus : chaque nœud et le nom de l'IP virtuelle (ex. : https://dns1.mondomaine.lan:8443). Une même passkey marche alors à chacune. L'adresse publique est ajoutée d'office. Vide = une seule adresse.")
            }
            error={errors.webauthnOrigins}
          >
            <Textarea
              id="rp-origins"
              rows={3}
              spellCheck={false}
              autoCapitalize="none"
              className="font-mono text-sm"
              placeholder={t("https://dns1.mondomaine.lan:8443\nhttps://dns2.mondomaine.lan:8443")}
              value={form.webauthnOrigins}
              onChange={(e) => set("webauthnOrigins", e.target.value)}
            />
          </Field>

          <Field
            label={t("Conservation du journal d'audit (jours)")}
            htmlFor="audit-days"
            help={errors.auditRetentionDays ? undefined : t("Entre 30 et 3650. Les entrées plus anciennes sont supprimées automatiquement.")}
            error={errors.auditRetentionDays}
          >
            <Input
              id="audit-days"
              type="number"
              inputMode="numeric"
              min={30}
              max={3650}
              className="sm:max-w-40"
              value={form.auditRetentionDays}
              onChange={(e) => set("auditRetentionDays", e.target.value)}
            />
          </Field>
        </CardContent>
        <CardFooter className="justify-end gap-2 border-t pt-6">
          <Button
            type="button"
            variant="ghost"
            disabled={!dirty || save.isPending}
            onClick={() => {
              if (settings.data) setForm(toForm(settings.data))
              setErrors({})
            }}
          >
            {t("Annuler")}
          </Button>
          <Button type="submit" disabled={!dirty || save.isPending}>
            {save.isPending && <Loader2 className="animate-spin" />}
            {t("Enregistrer")}
          </Button>
        </CardFooter>
      </Card>
    </form>
  )
}
