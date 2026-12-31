import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { MonitorSmartphone } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/api/client"
import { qk } from "@/api/queries"
import type { Session } from "@/api/types"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { LoadError } from "@/components/form-field"
import { WriteGuard } from "@/components/read-only"
import { BlockSpinner } from "@/components/spinner"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { describeUserAgent, formatDateTime, formatRelative } from "@/lib/format"
import { t } from "@/lib/i18n"

export function SessionsTab() {
  const qc = useQueryClient()
  const list = useQuery({ queryKey: qk.sessions, queryFn: () => api.get("/me/sessions") })
  const [revoking, setRevoking] = React.useState<Session | null>(null)

  const revoke = useMutation({
    mutationFn: (id: string) => api.delete("/me/sessions/{id}", { params: { id } }),
    onSuccess: () => {
      toast.success(t("Session fermée."))
      void qc.invalidateQueries({ queryKey: qk.sessions })
    },
  })

  const [closingOthers, setClosingOthers] = React.useState(false)
  const revokeOthers = useMutation({
    mutationFn: () => api.delete("/me/sessions"),
    onSuccess: () => {
      toast.success(t("Vos autres sessions sont fermées."))
      void qc.invalidateQueries({ queryKey: qk.sessions })
    },
  })

  const items = [...(list.data?.items ?? [])].sort((a, b) => Number(!!b.current) - Number(!!a.current))

  return (
    <Card>
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1.5">
          <CardTitle icon={MonitorSmartphone}>{t("Sessions ouvertes")}</CardTitle>
          <CardDescription>{t("Fermez les sessions que vous ne reconnaissez pas.")}</CardDescription>
        </div>
        {items.length > 1 && (
          <WriteGuard>
            <Button variant="outline" onClick={() => setClosingOthers(true)}>
              {t("Fermer toutes mes autres sessions")}
            </Button>
          </WriteGuard>
        )}
      </CardHeader>
      <CardContent>
        {list.isPending ? (
          <BlockSpinner />
        ) : list.isLoadingError ? (
          <LoadError error={list.error} onRetry={() => void list.refetch()} retrying={list.isFetching} />
        ) : (
          <div className="rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{t("Appareil")}</TableHead>
                  <TableHead className="hidden sm:table-cell">{t("Adresse IP")}</TableHead>
                  <TableHead className="hidden lg:table-cell">{t("Ouverte le")}</TableHead>
                  <TableHead className="hidden md:table-cell">{t("Dernière activité")}</TableHead>
                  <TableHead className="hidden lg:table-cell">{t("Expire le")}</TableHead>
                  <TableHead>
                    <span className="sr-only">{t("Actions")}</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((s) => (
                  <TableRow key={s.id}>
                    <TableCell>
                      <div className="flex items-center gap-2">
                        <MonitorSmartphone className="size-4 text-muted-foreground" />
                        <span title={s.userAgent}>{describeUserAgent(s.userAgent)}</span>
                        {s.current && <Badge variant="secondary">{t("Cette session")}</Badge>}
                      </div>
                      {/* Small screens: the hidden columns that matter, under the device. */}
                      <div className="mt-1 pl-6 text-xs text-muted-foreground md:hidden">
                        <span className="font-mono sm:hidden">{s.ip} · </span>
                        {formatRelative(s.lastSeenAt)}
                      </div>
                    </TableCell>
                    <TableCell className="hidden font-mono text-xs sm:table-cell">{s.ip}</TableCell>
                    <TableCell className="hidden lg:table-cell">{formatDateTime(s.createdAt)}</TableCell>
                    <TableCell className="hidden md:table-cell">{formatRelative(s.lastSeenAt)}</TableCell>
                    <TableCell className="hidden lg:table-cell">{formatDateTime(s.expiresAt)}</TableCell>
                    <TableCell className="text-right">
                      {!s.current && (
                        <Button variant="outline" size="sm" onClick={() => setRevoking(s)}>
                          {t("Fermer")}
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
      <ConfirmDialog
        open={!!revoking}
        onOpenChange={(o) => !o && setRevoking(null)}
        title={t("Fermer cette session ?")}
        description={t("L'appareil « {name} » ({ip}) sera déconnecté.", { name: describeUserAgent(revoking?.userAgent), ip: revoking?.ip ?? "" })}
        confirmLabel={t("Fermer la session")}
        destructive
        onConfirm={() => revoking?.id && revoke.mutateAsync(revoking.id)}
      />
      <ConfirmDialog
        open={closingOthers}
        onOpenChange={setClosingOthers}
        title={t("Fermer toutes vos autres sessions ?")}
        description={t("Tous vos autres appareils seront déconnectés. Vos jetons d'API continuent de marcher.")}
        confirmLabel={t("Fermer les sessions")}
        destructive
        onConfirm={() => revokeOthers.mutateAsync()}
      />
    </Card>
  )
}
