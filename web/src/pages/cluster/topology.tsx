import { Workflow } from "lucide-react"
import type { ClusterNode, ClusterView } from "@/api/types"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { LOCALE } from "@/lib/format"
import { t } from "@/lib/i18n"
import { clip, withoutPrefix, witnessState, witnessTarget } from "@/lib/topology"
import { cn } from "@/lib/utils"

/*
 * Topology of the cluster, drawn as seen from this node: the two nodes, the
 * witness and the virtual IP, with the state of each link. What this node
 * cannot see (the other node's link to the witness) is drawn as unknown.
 */

type LinkState = "ok" | "down" | "unknown"

const stroke: Record<LinkState, string> = {
  ok: "stroke-success",
  down: "stroke-destructive",
  unknown: "stroke-muted-foreground/50",
}
const fill: Record<LinkState, string> = {
  ok: "fill-success",
  down: "fill-destructive",
  unknown: "fill-muted-foreground",
}
const linkLabel: Record<LinkState, string> = { ok: t("lien OK"), down: t("coupé"), unknown: t("inconnu d'ici") }

const roleLabel: Record<string, string> = {
  primary: t("primaire"),
  secondary: t("secondaire"),
  standalone: t("seul"),
  fenced: t("isolé"),
  syncing: t("synchro"),
}

const W = 640
const NODE_W = 200
const NODE_H = 76
const LEFT = 130
const RIGHT = W - 130
const NODE_Y = 150
const VIP_Y = 34
const WIT_Y = 268

function Link({ x1, y1, x2, y2, state, label, lx, ly }: { x1: number; y1: number; x2: number; y2: number; state: LinkState; label?: string; lx?: number; ly?: number }) {
  return (
    <g>
      <line x1={x1} y1={y1} x2={x2} y2={y2} className={cn(stroke[state], "transition-colors")} strokeWidth={state === "ok" ? 3 : 2} strokeDasharray={state === "ok" ? undefined : "6 5"} />
      {label && (
        <text x={lx ?? (x1 + x2) / 2} y={ly ?? (y1 + y2) / 2 - 8} textAnchor="middle" className={cn("text-[11px]", fill[state])}>
          {label}
        </text>
      )}
    </g>
  )
}

function NodeBox({ n, cx, holdsVip }: { n?: ClusterNode; cx: number; holdsVip: boolean }) {
  const x = cx - NODE_W / 2
  const y = NODE_Y - NODE_H / 2
  const online = n?.self || n?.online
  const primary = n?.role === "primary"
  return (
    <g data-testid={`topo-node-${n?.self ? "self" : "peer"}`}>
      <rect
        x={x}
        y={y}
        width={NODE_W}
        height={NODE_H}
        rx={12}
        className={cn("fill-card stroke-2", !n ? "stroke-border" : online ? (primary ? "stroke-brand" : "stroke-border") : "stroke-destructive")}
        strokeDasharray={n ? undefined : "6 5"}
      />
      <circle cx={x + 18} cy={y + 22} r={5} className={!n ? "fill-muted-foreground/40" : online ? "fill-success" : "fill-destructive"} />
      <text x={x + 30} y={y + 26} className="fill-foreground text-[14px] font-semibold">
        {n ? clip(n.name || n.addr || "?", n.self ? 14 : 20) : t("autre nœud")}
        {n?.self ? t(" (ici)") : ""}
      </text>
      <text x={x + 18} y={y + 46} className="fill-muted-foreground font-mono text-[11px]">
        {n?.addr ? clip(n.addr, 25) : t("jamais vu")}
      </text>
      <text x={x + 18} y={y + 64} className={cn("text-[11px] font-medium", primary ? "fill-brand" : "fill-muted-foreground")}>
        {n ? (online ? (roleLabel[n.role ?? ""] ?? n.role) : t("injoignable")) : ""}
        {holdsVip ? t(" · tient l'IP virtuelle") : ""}
      </text>
    </g>
  )
}

export function TopologyCard({ view }: { view: ClusterView }) {
  const nodes = view.nodes ?? []
  const self = nodes.find((n) => n.self)
  const peer = nodes.find((n) => !n.self)
  const w = view.witness
  const hasWitness = !!w && w.mode !== "none"
  const vip = view.vip

  const peerLink: LinkState = !peer ? "unknown" : peer.online ? "ok" : "down"
  const selfWitness: LinkState = witnessState(w, self?.role)
  // The witness container knows the name of the primary: if it is the peer, the peer reached it.
  const peerWitness: LinkState = hasWitness && peer && w?.primary && w.primary === peer.name && peer.online ? "ok" : "unknown"
  // VIP holder: this node says whether it holds it; otherwise the primary (when it is the peer).
  const vipOnSelf = !!vip?.heldHere
  const vipOnPeer = !!vip && !vip.heldHere && peer?.role === "primary" && !!peer.online
  const vipX = vipOnSelf ? LEFT : vipOnPeer ? RIGHT : W / 2
  const height = hasWitness ? 300 : 200
  // The boxes follow their text (width of a character: 7.3 in mono, about 6.8 otherwise).
  const vipText = t("IP virtuelle {ip}", { ip: withoutPrefix(vip?.address ?? "") })
  const vipW = Math.max(190, vipText.length * 7.3 + 32)
  const witText = clip(`${t("Témoin")}${w?.mode === "ping" ? " (ping)" : ""}${w?.address ? ` · ${witnessTarget(w.address)}` : ""}`, 60)
  const witW = Math.max(180, witText.length * 6.8 + 28)

  return (
    <Card className="my-4 gap-2" data-testid="cluster-topology">
      <CardHeader>
        <CardTitle icon={Workflow} className="text-base">{t("Schéma du cluster")}</CardTitle>
        <CardDescription>{t("Vu depuis ce nœud. Trait plein vert : lien OK ; rouge pointillé : coupé ; gris pointillé : inconnu d'ici.")}</CardDescription>
      </CardHeader>
      <CardContent>
        <svg
          viewBox={`0 ${vip ? 0 : 80} ${W} ${vip ? height : height - 80}`}
          className="mx-auto block w-full max-w-3xl"
          role="img"
          aria-label={`${t("Nœud {a} {l} avec {b}", { a: self?.name ?? t("local"), l: linkLabel[peerLink], b: peer?.name ?? t("l'autre nœud") })}${hasWitness ? t(", témoin {l}", { l: linkLabel[selfWitness] }) : ""}${vip ? t(", IP virtuelle {ip}", { ip: String(vip.address) }) : ""}`}
        >
          {vip && (
            <g data-testid="topo-vip">
              <Link x1={W / 2} y1={VIP_Y + 16} x2={vipX} y2={NODE_Y - NODE_H / 2} state={vipOnSelf || vipOnPeer ? "ok" : "down"} />
              <rect x={W / 2 - vipW / 2} y={VIP_Y - 18} width={vipW} height={36} rx={18} className={cn("fill-card stroke-2", vip.error ? "stroke-destructive" : "stroke-brand")} />
              <text x={W / 2} y={VIP_Y + 5} textAnchor="middle" className="fill-foreground font-mono text-[12px]">
                {vipText}
              </text>
            </g>
          )}
          <Link
            x1={LEFT + NODE_W / 2}
            y1={NODE_Y}
            x2={RIGHT - NODE_W / 2}
            y2={NODE_Y}
            state={peerLink}
            label={peer?.online && typeof peer.latencyMs === "number" ? `${peer.latencyMs.toLocaleString(LOCALE, { maximumFractionDigits: 1 })} ms` : linkLabel[peerLink]}
          />
          {hasWitness && (
            <>
              <Link x1={LEFT} y1={NODE_Y + NODE_H / 2} x2={W / 2 - 40} y2={WIT_Y - 16} state={selfWitness} />
              <Link x1={RIGHT} y1={NODE_Y + NODE_H / 2} x2={W / 2 + 40} y2={WIT_Y - 16} state={peerWitness} />
              <g data-testid="topo-witness">
                <rect x={W / 2 - witW / 2} y={WIT_Y - 18} width={witW} height={36} rx={8} className={cn("fill-card stroke-2", selfWitness === "down" ? "stroke-destructive" : "stroke-border")} />
                <text x={W / 2} y={WIT_Y + 4} textAnchor="middle" className="fill-foreground text-[12px]">
                  {witText}
                </text>
              </g>
            </>
          )}
          <NodeBox n={self} cx={LEFT} holdsVip={vipOnSelf} />
          <NodeBox n={peer} cx={RIGHT} holdsVip={vipOnPeer} />
        </svg>
      </CardContent>
    </Card>
  )
}
