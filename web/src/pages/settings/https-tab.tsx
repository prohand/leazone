import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { BadgeCheck, FileKey, FileUp, Loader2, ShieldAlert, TriangleAlert, Upload } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { TlsInfo } from "@/api/types"
import { CopyButton } from "@/components/copy-button"
import { AcmeCard } from "./acme-card"
import { KeyExchange } from "@/components/key-exchange"
import { BlockSpinner } from "@/components/spinner"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import { LoadError } from "@/components/form-field"
import { useUnsavedChanges } from "@/components/unsaved-changes"
import { isOldCertKey } from "@/lib/cert-key"
import { fieldError } from "@/lib/errors"
import { formatDateTime } from "@/lib/format"
import { t, tr } from "@/lib/i18n"
import { serverName } from "@/lib/server-text"

const sourceLabel: Record<NonNullable<TlsInfo["source"]>, string> = {
  selfsigned: t("Auto-signé"),
  import: t("Importé depuis l'interface"),
  file: t("Fichier (/data/tls)"),
  acme: t("Let's Encrypt (renouvelé automatiquement)"),
}

/** What to do about a key too short, by origin of the certificate. */
const oldKeyAdvice: Record<NonNullable<TlsInfo["source"]>, string> = {
  selfsigned: t("Leazone passera à P-384 tout seul au prochain renouvellement."),
  import: t("Importez un certificat avec une clé P-384 ou RSA 3072."),
  file: t("Remplacez les fichiers de /data/tls par un certificat avec une clé P-384 ou RSA 3072."),
  acme: t("Leazone passera à P-384 tout seul au prochain renouvellement, ou tout de suite avec une nouvelle demande."),
}

function daysLeft(notAfter?: string) {
  if (!notAfter) return null
  return Math.floor((new Date(notAfter).getTime() - Date.now()) / 86400_000)
}

export function HttpsTab() {
  const tls = useQuery({ queryKey: qk.tls, queryFn: () => api.get("/settings/tls") })
  return (
    <div className="space-y-6">
      <Card data-testid="cert-current">
        <CardHeader>
          <CardTitle icon={BadgeCheck}>{t("Certificat actuel")}</CardTitle>
          <CardDescription>{t("Certificat présenté par Leazone sur le port HTTPS.")}</CardDescription>
        </CardHeader>
        <CardContent>
          {tls.isPending ? (
            <BlockSpinner />
          ) : tls.isLoadingError ? (
            <LoadError error={tls.error} onRetry={() => void tls.refetch()} retrying={tls.isFetching} />
          ) : (
            <TlsDetails info={tls.data} />
          )}
        </CardContent>
      </Card>
      <AcmeCard />
      <ImportCard />
    </div>
  )
}

function TlsDetails({ info }: { info: TlsInfo }) {
  const left = daysLeft(info.notAfter)
  return (
    <div className="space-y-4">
      {info.source === "selfsigned" && (
        <Alert variant="destructive">
          <ShieldAlert />
          <AlertDescription>
            {t("Certificat auto-signé : à remplacer avant la mise en production. Les passkeys ne fonctionneront pas.")}
          </AlertDescription>
        </Alert>
      )}
      {isOldCertKey(info.key) && (
        <Alert className="border-warning/50 bg-warning/5" data-testid="old-cert-key">
          <TriangleAlert className="text-warning" />
          <AlertTitle>{t("{alg} n'est plus conseillé", { alg: info.key })}</AlertTitle>
          <AlertDescription>
            <p>
              {t("Le NIST demande d'abandonner les courbes de moins de 384 bits avant la fin de 2027.")}{" "}
              {info.source && oldKeyAdvice[info.source]}
            </p>
          </AlertDescription>
        </Alert>
      )}
      <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-[max-content_1fr]">
        <dt className="text-muted-foreground">{t("Source")}</dt>
        <dd>
          <Badge variant={info.source === "selfsigned" ? "destructive" : "secondary"}>
            {info.source ? sourceLabel[info.source] : "—"}
          </Badge>
        </dd>
        <dt className="text-muted-foreground">{t("Sujet")}</dt>
        <dd className="break-all">{serverName(info.subject) || "—"}</dd>
        <dt className="text-muted-foreground">{t("Noms")}</dt>
        <dd className="flex flex-wrap gap-1.5">
          {info.dnsNames?.length
            ? info.dnsNames.map((n) => (
                <Badge key={n} variant="outline" className="font-mono">
                  {n}
                </Badge>
              ))
            : "—"}
        </dd>
        {info.key && (
          <>
            <dt className="text-muted-foreground">{t("Type de clé")}</dt>
            <dd>{info.key}</dd>
          </>
        )}
        <dt className="text-muted-foreground">{t("Valide du")}</dt>
        <dd>{formatDateTime(info.notBefore)}</dd>
        <dt className="text-muted-foreground">{t("Expire le")}</dt>
        <dd className="flex flex-wrap items-center gap-2">
          {formatDateTime(info.notAfter)}
          {left !== null &&
            (left < 0 ? (
              <Badge variant="destructive">{t("Expiré")}</Badge>
            ) : left < 30 ? (
              <Badge variant="outline" className="text-warning">
                {tr(`Dans ${left} jour${left > 1 ? "s" : ""}`, `In ${left} day${left === 1 ? "" : "s"}`)}
              </Badge>
            ) : (
              <span className="text-muted-foreground">{t("(dans {n} jours)", { n: left })}</span>
            ))}
        </dd>
        <dt className="text-muted-foreground">{t("Empreinte SHA-256")}</dt>
        <dd className="flex items-start gap-2">
          <code className="font-mono text-xs break-all">{info.fingerprintSha256 || "—"}</code>
          {info.fingerprintSha256 && <CopyButton value={info.fingerprintSha256} iconOnly size="icon-sm" variant="ghost" />}
        </dd>
        {info.connection && (
          <>
            <dt className="text-muted-foreground">{t("Votre connexion")}</dt>
            <dd>
              {info.connection.keyExchange ? (
                <KeyExchange value={info.connection.keyExchange} />
              ) : info.connection.viaProxy ? (
                <span className="text-muted-foreground">{t("Elle s'arrête au reverse proxy : c'est à lui de proposer l'échange post-quantique.")}</span>
              ) : (
                "—"
              )}
            </dd>
          </>
        )}
      </dl>
    </div>
  )
}

function PemField({
  id,
  label,
  help,
  value,
  onChange,
  error,
}: {
  id: string
  label: string
  help: string
  value: string
  onChange: (v: string) => void
  error?: string
}) {
  const fileRef = React.useRef<HTMLInputElement>(null)
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2">
        <Label htmlFor={id}>{label}</Label>
        <Button type="button" variant="outline" size="sm" onClick={() => fileRef.current?.click()}>
          <FileKey /> {t("Choisir un fichier")}
        </Button>
        <input
          ref={fileRef}
          type="file"
          accept=".pem,.crt,.cer,.key,text/plain,application/x-pem-file"
          className="hidden"
          onChange={async (e) => {
            const f = e.target.files?.[0]
            if (f) onChange(await f.text())
            e.target.value = ""
          }}
        />
      </div>
      <Textarea
        id={id}
        rows={7}
        spellCheck={false}
        className="font-mono text-xs"
        placeholder="-----BEGIN …-----"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      <p className="text-xs text-muted-foreground">{help}</p>
      {error && <p className="text-sm text-destructive">{error}</p>}
    </div>
  )
}

function ImportCard() {
  const qc = useQueryClient()
  const [cert, setCert] = React.useState("")
  const [key, setKey] = React.useState("")
  useUnsavedChanges(cert.trim() !== "" || key.trim() !== "")

  const upload = useMutation({
    mutationFn: () => api.post("/settings/tls", { body: { certPem: cert.trim() + "\n", keyPem: key.trim() + "\n" } }),
    onSuccess: (info) => {
      // The answer has no `connection`: this one has not changed.
      qc.setQueryData<TlsInfo>(qk.tls, (old) => ({ connection: old?.connection, ...info }))
      void qc.invalidateQueries({ queryKey: qk.systemInfo })
      setCert("")
      setKey("")
      toast.success(t("Certificat importé."), { description: t("Rechargez la page pour utiliser le nouveau certificat.") })
    },
  })

  const valid = cert.includes("-----BEGIN CERTIFICATE-----") && /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(key)

  return (
    <Card>
      <CardHeader>
        <CardTitle icon={FileUp}>{t("Importer un certificat")}</CardTitle>
        <CardDescription>
          {t("Format PEM. Le certificat est copié sur l'autre nœud en cas de haute disponibilité.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-6 lg:grid-cols-2">
        <PemField
          id="cert-pem"
          label={t("Certificat")}
          help={t("Le certificat du serveur d'abord, puis les certificats intermédiaires.")}
          value={cert}
          onChange={setCert}
          error={fieldError(upload.error, "certPem")}
        />
        <PemField
          id="key-pem"
          label={t("Clé privée")}
          help={t("Clé non chiffrée (sans mot de passe). Elle est stockée chiffrée par Leazone.")}
          value={key}
          onChange={setKey}
          error={fieldError(upload.error, "keyPem")}
        />
      </CardContent>
      <CardFooter className="justify-end border-t pt-6">
        <Button onClick={() => upload.mutate()} disabled={!valid || upload.isPending}>
          {upload.isPending ? <Loader2 className="animate-spin" /> : <Upload />}
          {t("Importer")}
        </Button>
      </CardFooter>
    </Card>
  )
}
