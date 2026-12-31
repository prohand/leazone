import { Cctv, Laptop, MonitorSmartphone, Printer, Router, Server, Smartphone, Tablet, Tv } from "lucide-react"
import { expect, it } from "vitest"
import { deviceIcon } from "./device-icon"

it.each([
  ["tv-salon", Tv],
  ["Apple-TV", Tv],
  ["iPhone-de-Lea", Smartphone],
  ["iPad", Tablet],
  ["portable-marc", Laptop],
  ["DESKTOP-8F3K2", Laptop],
  ["srv_db", Server],
  ["proxmox.maison.lan", Server],
  ["cam-entree", Cctv],
  ["Imprimante bureau", Printer],
  ["ap-etage", Router],
])("icône devinée pour %s", (name, icon) => {
  expect(deviceIcon(name)).toBe(icon)
})

it("le premier nom qui dit quelque chose l'emporte", () => {
  expect(deviceIcon("Salon", "iphone")).toBe(Smartphone)
  expect(deviceIcon("Tablette du salon", "android-1234")).toBe(Tablet)
})

it("icône générale quand le nom ne dit rien", () => {
  for (const n of [undefined, null, "", "Marc", "apache", "vmware"]) expect(deviceIcon(n)).toBe(MonitorSmartphone)
})
