import { useSearchParams } from "react-router"
import { Fingerprint, KeyRound, LifeBuoy, MonitorSmartphone, Smartphone, UserRound } from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { WriteGuard } from "@/components/read-only"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { t } from "@/lib/i18n"
import { PasskeysTab } from "./passkeys-tab"
import { ProfileTab } from "./profile-tab"
import { RecoveryTab } from "./recovery-tab"
import { SessionsTab } from "./sessions-tab"
import { TokensTab } from "./tokens-tab"
import { TotpTab } from "./totp-tab"

// `local`: changes stay on this node (allowed on a read-only cluster secondary).
const tabs = [
  { value: "profile", icon: UserRound, label: t("Profil"), Component: ProfileTab, local: false },
  { value: "passkeys", icon: Fingerprint, label: t("Passkeys"), Component: PasskeysTab, local: false },
  { value: "totp", icon: Smartphone, label: "TOTP", Component: TotpTab, local: false },
  { value: "recovery", icon: LifeBuoy, label: t("Codes de secours"), Component: RecoveryTab, local: false },
  { value: "sessions", icon: MonitorSmartphone, label: t("Sessions"), Component: SessionsTab, local: true },
  { value: "tokens", icon: KeyRound, label: t("Jetons d'API"), Component: TokensTab, local: false },
] as const

export default function AccountPage() {
  const [params, setParams] = useSearchParams()
  const current = tabs.some((t) => t.value === params.get("tab")) ? params.get("tab")! : "profile"
  return (
    <>
      <PageHeader title={t("Mon compte")} description={t("Profil, méthodes de connexion, sessions et jetons d'API.")} />
      <Tabs value={current} onValueChange={(v) => setParams({ tab: v }, { replace: true })}>
        <div className="-mx-4 overflow-x-auto px-4 sm:mx-0 sm:px-0">
          <TabsList>
            {tabs.map((t) => (
              <TabsTrigger key={t.value} value={t.value}>
                <t.icon /> {t.label}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>
        {tabs.map((t) => (
          <TabsContent key={t.value} value={t.value} className="mt-4">
            {t.local ? (
              <t.Component />
            ) : (
              <WriteGuard block>
                <t.Component />
              </WriteGuard>
            )}
          </TabsContent>
        ))}
      </Tabs>
    </>
  )
}
