import * as React from "react"
import { useSearchParams } from "react-router"
import { AppWindow, Ban, CircleCheck, Crosshair, ListChecks, SlidersHorizontal } from "lucide-react"
import { PageHeader } from "@/components/page-header"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { t } from "@/lib/i18n"
import { CheckCard } from "./check-card"
import { ListsTab } from "./lists-tab"
import { PoliciesTab } from "./policies-tab"
import { RulesTab } from "./rules-tab"
import { ServicesTab } from "./services-tab"
import { SettingsTab } from "./settings-tab"
import { StatusCard, TopBlockedCard } from "./status"

const tabs = [
  { value: "lists", icon: ListChecks, label: t("Listes") },
  { value: "deny", icon: Ban, label: t("Liste noire") },
  { value: "allow", icon: CircleCheck, label: t("Liste blanche") },
  { value: "services", icon: AppWindow, label: t("Services") },
  { value: "policies", icon: Crosshair, label: t("Où bloquer") },
  { value: "settings", icon: SlidersHorizontal, label: t("Réglages") },
] as const
type Tab = (typeof tabs)[number]["value"]

export default function BlockingPage() {
  const [params, setParams] = useSearchParams()
  const asked = params.get("tab")
  const tab: Tab = tabs.some((x) => x.value === asked) ? (asked as Tab) : "lists"
  const focusTest = params.get("test") === "1"

  // ⌘K "Tester un domaine" lands here with ?test=1: the test box takes the
  // focus (child effect first), then the flag is dropped so it works again.
  React.useEffect(() => {
    if (!focusTest) return
    const next = new URLSearchParams(params)
    next.delete("test")
    setParams(next, { replace: true })
  }, [focusTest, params, setParams])

  return (
    <>
      <PageHeader
        title={t("Blocage")}
        description={t("Bloque les publicités, les traqueurs et des services entiers (réseaux sociaux, jeux…), pour tout le réseau ou une partie.")}
      />
      <div className="space-y-6">
        <StatusCard />
        <div className="grid gap-6 lg:grid-cols-2 lg:items-start [&>*]:min-w-0">
          <TopBlockedCard />
          <CheckCard focus={focusTest} />
        </div>
        <Tabs
          value={tab}
          onValueChange={(v) => {
            const next = new URLSearchParams(params)
            next.set("tab", v)
            setParams(next, { replace: true })
          }}
        >
          <div className="-mx-4 overflow-x-auto px-4 sm:mx-0 sm:px-0">
            <TabsList>
              {tabs.map((x) => (
                <TabsTrigger key={x.value} value={x.value}>
                  <x.icon /> {x.label}
                </TabsTrigger>
              ))}
            </TabsList>
          </div>
          <TabsContent value="lists" className="mt-4">
            <ListsTab />
          </TabsContent>
          <TabsContent value="deny" className="mt-4">
            <RulesTab kind="deny" />
          </TabsContent>
          <TabsContent value="allow" className="mt-4">
            <RulesTab kind="allow" />
          </TabsContent>
          <TabsContent value="services" className="mt-4">
            <ServicesTab />
          </TabsContent>
          <TabsContent value="policies" className="mt-4">
            <PoliciesTab />
          </TabsContent>
          <TabsContent value="settings" className="mt-4">
            <SettingsTab />
          </TabsContent>
        </Tabs>
      </div>
    </>
  )
}
