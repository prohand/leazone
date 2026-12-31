import type { LucideIcon } from "lucide-react"
import { Cctv, Gamepad2, HardDrive, House, Laptop, MonitorSmartphone, Phone, Printer, Router, Server, Smartphone, Speaker, Tablet, Tv, Watch } from "lucide-react"

/*
 * Icon of a device, guessed from its name: the DHCP host name or the one given
 * by a user. Only a drawing, never a fact: a client writes its own host name.
 */

// First match wins: "apple-tv" is a TV, "ipad" is not a phone.
const kinds: [RegExp, LucideIcon][] = [
  [/print|imprimante|laserjet|officejet|deskjet|epson|brother|canon|\bhp[0-9a-f]{6}/, Printer],
  [/\btv\b|tele\b|television|bravia|chromecast|roku|firetv|fire-tv|shield|webos/, Tv],
  [/cam\b|camera|cctv|\bnvr\b|doorbell|sonnette/, Cctv],
  [/watch|montre/, Watch],
  [/ipad|tablet/, Tablet],
  [/voip|sip\b|ipphone|ip-phone|yealink|snom|polycom/, Phone],
  [/iphone|android|galaxy|pixel|phone|mobile|redmi|oneplus|xiaomi/, Smartphone],
  [/xbox|playstation|\bps[345]\b|nintendo|switch-oled|steamdeck/, Gamepad2],
  [/sonos|speaker|enceinte|homepod|alexa|echo\b|google-home|nest-/, Speaker],
  [/\bnas\b|synology|diskstation|qnap|truenas/, HardDrive],
  [/router|routeur|gateway|\bap\b|\bap[0-9]|switch|unifi|openwrt|mikrotik|firewall|pfsense|opnsense|\bbox\b/, Router],
  [/\bsrv|serve|proxmox|\bpve|esxi|docker|\bvm\b|\bvm[0-9]|\bdb\b|\bweb\b|leazone|raspberry|\bpi\b/, Server],
  [/shelly|tasmota|\besp|sonoff|\bhue\b|thermostat|domoti|homeassistant|home-assistant/, House],
  [/laptop|portable|macbook|notebook|thinkpad|\bpc\b|desktop|\bimac|poste|workstation/, Laptop],
]

export function deviceIcon(...names: (string | null | undefined)[]): LucideIcon {
  for (const n of names) {
    // "srv_db" and "tv.salon": every separator ends a word.
    const name = (n ?? "").toLowerCase().replace(/[^a-z0-9]+/g, "-")
    const hit = name && kinds.find(([re]) => re.test(name))
    if (hit) return hit[1]
  }
  return MonitorSmartphone
}
