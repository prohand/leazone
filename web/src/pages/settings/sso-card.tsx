import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { CheckCircle2, Loader2, LogIn, PlugZap, Plus, Trash2, TriangleAlert, Users, XCircle } from "lucide-react"
import { Link } from "react-router"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { Role, SsoInput, SsoSettings } from "@/api/types"
import { CopyButton } from "@/components/copy-button"
import { Field, FormError, LoadError } from "@/components/form-field"
import { BlockSpinner } from "@/components/spinner"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { useUnsavedChanges } from "@/components/unsaved-changes"
import { fieldError, formError, toastError } from "@/lib/errors"
import { formatDateTime } from "@/lib/format"
import { t } from "@/lib/i18n"
import { roleLabel } from "@/lib/permissions"
import { useSyncedForm } from "@/lib/synced-form"
import { serverText } from "@/lib/server-text"

const roles: Role[] = ["admin", "operator", "readonly"]

/** Fields that show their own error; the others go to the line above the buttons. */
const FIELDS = ["enabled", "name", "issuer", "clientId", "clientSecret", "scopes", "caPem", "groupsClaim", "groups", "defaultRole", "acrValues"]

type Form = Omit<Required<SsoInput>, "scopes" | "acrValues"> & { scopes: string; acrValues: string }

const toForm = (v: SsoSettings): Form => ({
  enabled: v.enabled,
  name: v.name,
  issuer: v.issuer,
  clientId: v.clientId,
  clientSecret: "",
  publicClient: v.publicClient,
  scopes: v.scopes.join(" "),
  caPem: v.caPem,
  autoCreate: v.autoCreate,
  groupsClaim: v.groupsClaim,
  groups: v.groups,
  defaultRole: v.defaultRole,
  syncRole: v.syncRole,
  trustMfa: v.trustMfa,
  acrValues: v.acrValues.join(" "),
})

const words = (s: string) => s.split(/[\s,;]+/).filter(Boolean)

export function SsoCard() {
  const q = useQuery({ queryKey: qk.ssoSettings, queryFn: () => api.get("/settings/sso") })
  if (q.isPending) return <BlockSpinner />
  if (q.isLoadingError) return <LoadError error={q.error} onRetry={() => void q.refetch()} retrying={q.isFetching} />
  return (
    <div className="space-y-6">
      <SsoForm view={q.data} />
      <RefusedCard view={q.data} />
    </div>
  )
}

/** Identities that get no account by themselves, until an administrator allows them. */
function RefusedCard({ view }: { view: SsoSettings }) {
  const qc = useQueryClient()
  const allow = useMutation({
    mutationFn: (r: SsoSettings["refused"][number]) => api.delete("/settings/sso/refused/{id}", { params: { id: r.id } }),
    onSuccess: (_, r) => {
      toast.success(t("{name} peut à nouveau demander un compte.", { name: r.label || r.username }))
      return qc.invalidateQueries({ queryKey: qk.ssoSettings })
    },
  })
  if (!view.autoCreate || view.refused.length === 0) return null
  return (
    <Card data-testid="sso-refused">
      <CardHeader>
        <CardTitle icon={Users}>{t("Identités sans compte automatique")}</CardTitle>
        <CardDescription>
          {t("Leazone ne leur crée pas de compte à la connexion : le premier nom demandé était déjà pris, ou l'identité a été dissociée de son compte. « Autoriser » leur permet d'en demander un à nouveau. Lier l'identité depuis « Mon compte » suffit aussi.")}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <ul className="max-h-96 divide-y overflow-y-auto">
          {view.refused.map((r) => (
            <li key={r.id} className="flex items-center gap-3 py-2 text-sm">
              <div className="min-w-0 flex-1 break-words">
                <p className="font-medium">{r.label || t("Identité sans nom")}</p>
                <p className="text-xs text-muted-foreground">
                  {r.reason === "unlinked"
                    ? t("Dissociée du compte {name}", { name: r.username })
                    : t("Nom demandé, déjà pris : {name}", { name: r.username })}
                  {" · "}
                  {formatDateTime(r.createdAt)}
                </p>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                aria-label={t("Autoriser {name}", { name: r.label || r.username })}
                disabled={allow.isPending}
                onClick={() => allow.mutate(r)}
              >
                {t("Autoriser")}
              </Button>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  )
}

/** Switch with its name and an explanation next to it. */
function Toggle({
  id,
  label,
  help,
  checked,
  onChange,
}: {
  id: string
  label: string
  help: React.ReactNode
  checked: boolean
  onChange: (v: boolean) => void
}) {
  return (
    <div data-field="" className="flex max-w-3xl items-start gap-3">
      <Switch id={id} checked={checked} onCheckedChange={onChange} aria-describedby={`${id}-help`} className="mt-0.5" />
      <div className="min-w-0 space-y-1">
        <Label htmlFor={id} className="leading-snug">
          {label}
        </Label>
        <p id={`${id}-help`} className="text-xs text-muted-foreground">
          {help}
        </p>
      </div>
    </div>
  )
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="space-y-6 border-t pt-6">
      <h3 className="font-medium">{title}</h3>
      {children}
    </section>
  )
}

function SsoForm({ view }: { view: SsoSettings }) {
  const qc = useQueryClient()
  const saved = React.useMemo(() => toForm(view), [view])
  const [form, setForm] = useSyncedForm(saved)
  const dirty = JSON.stringify(form) !== JSON.stringify(saved)
  useUnsavedChanges(dirty)
  const set = (patch: Partial<Form>) => setForm((f) => ({ ...f, ...patch }))
  const setGroup = (i: number, patch: Partial<Form["groups"][number]>) =>
    set({ groups: form.groups.map((g, n) => (n === i ? { ...g, ...patch } : g)) })

  const save = useMutation({
    mutationFn: () => {
      const body: SsoInput = {
        ...form,
        scopes: words(form.scopes),
        acrValues: words(form.acrValues),
        groups: form.groups.filter((g) => g.group.trim()),
        clientSecret: form.publicClient ? "" : form.clientSecret,
      }
      return api.put("/settings/sso", { body })
    },
    meta: { silent: true },
    onSuccess: (v) => {
      qc.setQueryData(qk.ssoSettings, v)
      // The secret is never shown again.
      setForm(toForm(v))
      void qc.invalidateQueries({ queryKey: qk.systemInfo })
      void qc.invalidateQueries({ queryKey: qk.me, exact: true })
      void qc.invalidateQueries({ queryKey: qk.users })
      toast.success(t("Connexion unique enregistrée."))
    },
    onError: (e) => toastError(e),
  })

  // Checks what is typed, before it is saved.
  const test = useMutation({
    mutationFn: () => api.post("/settings/sso/test", { body: { issuer: form.issuer.trim(), caPem: form.caPem } }),
    meta: { silent: true },
  })

  const err = (k: string) => fieldError(save.error, k)
  const issuerChanged = view.issuer !== "" && form.issuer.trim() !== view.issuer
  const keepSecret = view.secretSaved && !issuerChanged

  return (
    // noValidate: no native (English) bubbles, the server answers in French.
    <form
      noValidate
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate()
      }}
    >
      <Card data-testid="sso-card">
        <CardHeader>
          <CardTitle icon={LogIn}>{t("Connexion unique (SSO)")}</CardTitle>
          <CardDescription>
            {t("Se connecter à Leazone avec un fournisseur d'identité OpenID Connect : Authentik, Keycloak, Entra ID, Google Workspace… Les mots de passe et les passkeys de Leazone marchent toujours.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <div className="space-y-2">
            <Toggle
              id="sso-enabled"
              label={t("Activer la connexion unique")}
              help={t("Ajoute un bouton à la page de connexion.")}
              checked={form.enabled}
              onChange={(enabled) => set({ enabled })}
            />
            {err("enabled") && <p className="text-sm text-destructive">{err("enabled")}</p>}
            {view.enabled && !form.enabled && (
              <p className="text-xs text-warning">{t("Les sessions ouvertes par le fournisseur seront fermées.")}</p>
            )}
          </div>

          {view.redirectUri ? (
            <Field
              label={t("Adresse de retour (redirect URI)")}
              htmlFor="sso-redirect"
              help={t("À copier telle quelle dans l'application créée chez le fournisseur.")}
            >
              <div className="flex gap-2">
                <Input id="sso-redirect" readOnly value={view.redirectUri} className="font-mono text-sm" onFocus={(e) => e.target.select()} />
                <CopyButton value={view.redirectUri} iconOnly />
              </div>
            </Field>
          ) : (
            <Alert>
              <TriangleAlert />
              <AlertDescription>
                <p>
                  {t("Indiquez d'abord l'adresse publique en https:// de l'interface : le fournisseur y renvoie les utilisateurs.")}{" "}
                  <Link to="/settings?tab=general" className="underline underline-offset-4">
                    {t("Ouvrir les réglages généraux")}
                  </Link>
                </p>
              </AlertDescription>
            </Alert>
          )}

          <Section title={t("Fournisseur d'identité")}>
            <Field label={t("Nom affiché")} htmlFor="sso-name" help={t("Sur le bouton de connexion (ex. : Authentik).")} error={err("name")}>
              <Input id="sso-name" maxLength={40} className="sm:max-w-sm" value={form.name} onChange={(e) => set({ name: e.target.value })} />
            </Field>
            <Field
              label={t("Adresse du fournisseur (issuer)")}
              htmlFor="sso-issuer"
              help={
                <span className="wrap-anywhere">
                  {t("Exactement comme le fournisseur l'annonce, avec ou sans « / » à la fin (Authentik : https://auth.mondomaine.lan/application/o/leazone/).")}
                </span>
              }
              error={err("issuer") ?? fieldError(test.error, "issuer")}
            >
              <div className="flex flex-col gap-2 sm:flex-row">
                <Input
                  id="sso-issuer"
                  type="url"
                  inputMode="url"
                  spellCheck={false}
                  autoCapitalize="none"
                  className="font-mono text-sm"
                  value={form.issuer}
                  onChange={(e) => {
                    set({ issuer: e.target.value })
                    test.reset()
                  }}
                />
                <Button type="button" variant="outline" onClick={() => test.mutate()} disabled={test.isPending || !form.issuer.trim()}>
                  {test.isPending ? <Loader2 className="animate-spin" /> : <PlugZap />}
                  {t("Tester")}
                </Button>
              </div>
            </Field>
            <div aria-live="polite" className="empty:hidden">
              {test.data && <TestResult result={test.data} />}
              {test.isError && <FormError message={formError(test.error, ["issuer", "caPem"])} />}
            </div>
            {issuerChanged && view.linkedUsers > 0 && (
              <Alert variant="destructive" className="max-w-3xl">
                <TriangleAlert />
                <AlertDescription>
                  {t("Comptes liés au fournisseur actuel : {n}. Avec une autre adresse, chacun devra être lié à nouveau.", { n: view.linkedUsers })}
                </AlertDescription>
              </Alert>
            )}
            <Field label={t("Identifiant client (client ID)")} htmlFor="sso-client" error={err("clientId")}>
              <Input
                id="sso-client"
                spellCheck={false}
                autoCapitalize="none"
                autoComplete="off"
                className="font-mono text-sm"
                value={form.clientId}
                onChange={(e) => set({ clientId: e.target.value })}
              />
            </Field>
            {!form.publicClient && (
              <Field
                label={t("Secret client")}
                htmlFor="sso-secret"
                help={
                  keepSecret
                    ? t("Un secret est enregistré. Laissez vide pour le garder.")
                    : issuerChanged && view.secretSaved
                      ? t("L'adresse a changé : saisissez à nouveau le secret. L'ancien n'est jamais envoyé à un autre serveur.")
                      : t("Donné par le fournisseur. Gardé chiffré, jamais réaffiché.")
                }
                error={err("clientSecret")}
              >
                <Input
                  id="sso-secret"
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={keepSecret ? "••••••••" : undefined}
                  value={form.clientSecret}
                  onChange={(e) => set({ clientSecret: e.target.value })}
                />
              </Field>
            )}
            <Toggle
              id="sso-public"
              label={t("Client public (sans secret)")}
              help={t("Seulement si le fournisseur ne donne pas de secret. La connexion reste protégée par PKCE.")}
              checked={form.publicClient}
              onChange={(publicClient) => set({ publicClient, clientSecret: "" })}
            />
            <Field
              label={t("Portées demandées (scopes)")}
              htmlFor="sso-scopes"
              help={t("Séparées par des espaces. « openid » est toujours demandée.")}
              error={err("scopes")}
            >
              <Input
                id="sso-scopes"
                spellCheck={false}
                autoCapitalize="none"
                className="font-mono text-sm"
                value={form.scopes}
                onChange={(e) => set({ scopes: e.target.value })}
              />
            </Field>
            <Field
              label={t("Autorité de certification interne (facultatif)")}
              htmlFor="sso-ca"
              help={t("Certificat PEM de l'autorité qui a signé celui du fournisseur, si elle n'est pas publique.")}
              error={err("caPem") ?? fieldError(test.error, "caPem")}
            >
              <Textarea
                id="sso-ca"
                rows={4}
                spellCheck={false}
                className="max-h-60 font-mono text-xs"
                placeholder="-----BEGIN CERTIFICATE-----"
                value={form.caPem}
                onChange={(e) => {
                  set({ caPem: e.target.value })
                  test.reset()
                }}
              />
            </Field>
          </Section>

          <Section title={t("Comptes et rôles")}>
            <p className="max-w-3xl text-sm text-muted-foreground">
              {t("Un compte existant n'est jamais relié tout seul, même avec le même nom ou le même e-mail : chacun lie le sien dans « Mon compte ». Comptes liés : {n}.", { n: view.linkedUsers })}
            </p>
            <Toggle
              id="sso-create"
              label={t("Créer les comptes à la première connexion")}
              help={t("Le nouveau compte n'a pas de mot de passe. Pour retirer l'accès à quelqu'un, désactivez son compte : supprimé, il serait créé à nouveau. Un nom déjà pris est refusé.")}
              checked={form.autoCreate}
              onChange={(autoCreate) => set({ autoCreate })}
            />
            <Toggle
              id="sso-sync"
              label={t("Mettre à jour le rôle à chaque connexion")}
              help={t("Le rôle suit les groupes du fournisseur, aussi pour les comptes liés à la main. Le dernier administrateur avec un mot de passe garde toujours son rôle.")}
              checked={form.syncRole}
              onChange={(syncRole) => set({ syncRole })}
            />
            {(form.autoCreate || form.syncRole) && (
              <>
                <Field
                  label={t("Champ des groupes (claim)")}
                  htmlFor="sso-claim"
                  help={t("Lu dans l'ID token. Keycloak, rôles du royaume : realm_access.roles.")}
                  error={err("groupsClaim")}
                >
                  <Input
                    id="sso-claim"
                    spellCheck={false}
                    autoCapitalize="none"
                    className="font-mono text-sm sm:max-w-sm"
                    value={form.groupsClaim}
                    onChange={(e) => set({ groupsClaim: e.target.value })}
                  />
                </Field>
                <div data-field="" id="sso-groups" role="group" aria-labelledby="sso-groups-label" className="max-w-3xl space-y-3">
                  <p id="sso-groups-label" className="text-sm leading-none font-medium">
                    {t("Rôle donné par groupe")}
                  </p>
                  {form.groups.map((g, i) => (
                    <div key={i} className="grid grid-cols-[minmax(0,1fr)_auto] gap-2 border-b pb-3 last:border-0 sm:grid-cols-[minmax(0,1fr)_12rem_auto] sm:border-0 sm:pb-0">
                      <Input
                        aria-label={t("Groupe {n}", { n: i + 1 })}
                        placeholder={t("Nom exact du groupe (Entra ID : son identifiant)")}
                        spellCheck={false}
                        autoCapitalize="none"
                        className="col-span-2 sm:col-span-1"
                        value={g.group}
                        onChange={(e) => setGroup(i, { group: e.target.value })}
                      />
                      <Select value={g.role} onValueChange={(v) => setGroup(i, { role: v as Role })}>
                        <SelectTrigger className="w-full" aria-label={t("Rôle du groupe {n}", { n: i + 1 })}>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {roles.map((r) => (
                            <SelectItem key={r} value={r}>
                              {roleLabel[r]}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        aria-label={t("Retirer le groupe {n}", { n: i + 1 })}
                        onClick={() => set({ groups: form.groups.filter((_, n) => n !== i) })}
                      >
                        <Trash2 />
                      </Button>
                    </div>
                  ))}
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={form.groups.length >= 50}
                    onClick={() => set({ groups: [...form.groups, { group: "", role: "readonly" }] })}
                  >
                    <Plus /> {t("Ajouter un groupe")}
                  </Button>
                  <p className="text-xs text-muted-foreground">{t("Avec plusieurs groupes, le rôle le plus élevé est donné.")}</p>
                  {err("groups") && <p className="text-sm text-destructive">{err("groups")}</p>}
                </div>
                <Field label={t("Sans aucun de ces groupes")} htmlFor="sso-default" error={err("defaultRole")}>
                  <Select value={form.defaultRole || "none"} onValueChange={(v) => set({ defaultRole: v === "readonly" ? v : "" })}>
                    <SelectTrigger id="sso-default" className="w-full sm:w-64">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="none">{t("Aucun accès")}</SelectItem>
                      <SelectItem value="readonly">{roleLabel.readonly}</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
              </>
            )}
          </Section>

          <Section title={t("Double authentification")}>
            <Toggle
              id="sso-mfa"
              label={t("Le fournisseur fait déjà la double authentification")}
              help={t("Désactivé (conseillé) : après le fournisseur, Leazone demande aussi sa passkey ou son code TOTP, comme après un mot de passe. Activé : Leazone fait confiance au fournisseur et ne demande plus rien. Qui prend le contrôle d'un compte chez le fournisseur entre alors directement dans Leazone.")}
              checked={form.trustMfa}
              onChange={(trustMfa) => set({ trustMfa })}
            />
            {form.trustMfa && (
              <Field
                label={t("Niveaux acceptés (acr, facultatif)")}
                htmlFor="sso-acr"
                help={t("Valeurs que le fournisseur met dans le jeton après un second facteur, séparées par des espaces. Avec une autre valeur, Leazone demande son propre second facteur. Vide : Leazone se fie à ce que dit le fournisseur (amr), sinon à ce réglage.")}
                error={err("acrValues")}
              >
                <Input
                  id="sso-acr"
                  spellCheck={false}
                  autoCapitalize="none"
                  className="font-mono text-sm"
                  value={form.acrValues}
                  onChange={(e) => set({ acrValues: e.target.value })}
                />
              </Field>
            )}
          </Section>
          <FormError message={formError(save.error, FIELDS)} />
        </CardContent>
        <CardFooter className="justify-end gap-2 border-t pt-6">
          <Button
            type="button"
            variant="ghost"
            disabled={!dirty || save.isPending}
            onClick={() => {
              setForm(saved)
              save.reset()
              test.reset()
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

function TestResult({ result }: { result: { ok: boolean; error?: string; warnings: string[] } }) {
  return (
    <div className="max-w-3xl space-y-1 text-sm">
      {result.ok ? (
        <p className="flex items-start gap-2">
          <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-success" />
          {t("Le fournisseur répond et sa configuration est correcte. L'identifiant client et le secret ne sont vérifiés qu'à la première connexion.")}
        </p>
      ) : (
        <p className="flex items-start gap-2 text-destructive">
          <XCircle className="mt-0.5 size-4 shrink-0" />
          <span className="min-w-0 break-words first-letter:uppercase">{serverText(result.error)}</span>
        </p>
      )}
      {result.warnings.map((w) => (
        <p key={w} className="flex items-start gap-2 text-warning">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" />
          {serverText(w)}
        </p>
      ))}
    </div>
  )
}
