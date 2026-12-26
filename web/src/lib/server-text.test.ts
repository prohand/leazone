import { afterEach, describe, expect, it, vi } from "vitest"
import { server, serverNames } from "@/locales/en/server"
import { makeServerText, serverNotes, serverText } from "./server-text"

const { text, list } = makeServerText(server)

describe("textes du serveur en anglais", () => {
  it("texte exact, avec ou sans majuscule et point final", () => {
    expect(text("adresse IP invalide")).toBe("invalid IP address")
    expect(text("Adresse IP invalide")).toBe("Invalid IP address")
    expect(text("Adresse IP invalide.")).toBe("Invalid IP address.")
    expect(text("Vérifiez les champs.")).toBe("Check the fields.")
  })
  it("valeurs : jamais modifiées, même si elles ressemblent à un message ou à une variable", () => {
    expect(text("la zone maison.lan existe déjà")).toBe("the zone maison.lan already exists")
    expect(text("zone inconnue : domaine")).toBe("unknown zone: domaine")
    expect(text("groupe en double : connexion refusée")).toBe("duplicate group: connexion refusée")
    expect(text("la réservation {1} ($& {0}) ne serait plus valide : nom d'hôte invalide")).toBe("the reservation {1} ($& {0}) would no longer be valid: invalid host name")
    expect(text("le nom a.b (x) [c]* n'appartient pas à la zone ^$")).toBe("the name a.b (x) [c]* does not belong to the zone ^$")
  })
  it("cause traduite à son tour", () => {
    expect(text("témoin injoignable : le primaire actuel (n1) est toujours en vie")).toBe("witness unreachable: the current primary (n1) is still alive")
    expect(text("Téléchargement impossible : le serveur a répondu 404")).toBe("Download failed: the server answered 404")
    expect(text("connexion impossible : dial tcp: no route")).toBe("cannot connect: dial tcp: no route")
    expect(text("l'option 3 est gérée par Leazone (passerelle)")).toBe("the option 3 is managed by Leazone (gateway)")
  })
  it("nom ou adresse, puis un message", () => {
    expect(text("9.9.9.9:53 : ce serveur ne répond pas")).toBe("9.9.9.9:53: this server does not answer")
    expect(text("nas : chose inconnue")).toBe("nas : chose inconnue")
  })
  it("messages joints par « ; » ou par une nouvelle ligne", () => {
    expect(text("10.0.0.1:53 : connexion refusée ; 10.0.0.2:53 : ce serveur ne répond pas")).toBe("10.0.0.1:53: connection refused; 10.0.0.2:53: this server does not answer")
    expect(text("nom invalide\nport invalide")).toBe("invalid name\ninvalid port")
    expect(text("nom invalide\nautre chose")).toBe("invalid name\nautre chose")
    // This message holds " ; " itself.
    const old = "10.0.0.1:53 : numéro de série 3 plus ancien que la copie (5) ; Rafraîchir copie la zone quand même"
    expect(text(old)).toBe("10.0.0.1:53: serial number 3 older than the copy (5); Refresh copies the zone anyway")
    expect(text(`10.0.0.2:53 : connexion refusée ; ${old}`)).toBe(
      "10.0.0.2:53: connection refused; 10.0.0.1:53: serial number 3 older than the copy (5); Refresh copies the zone anyway",
    )
  })
  it("règle de blocage avec ses jours et ses heures", () => {
    expect(text("service « YouTube » bloqué (partout, lun,mar 21:00-07:00)")).toBe('service "YouTube" blocked (everywhere, Mon,Tue 21:00-07:00)')
    expect(text("service « TikTok » (VLAN 20, sam,dim 08:00-12:00)")).toBe('service "TikTok" (VLAN 20, Sat,Sun 08:00-12:00)')
  })
  it("annulation refusée : liste des lignes changées depuis", () => {
    expect(
      text("Impossible d'annuler la modification 12, la configuration a changé depuis : nas.lan A (modifié depuis par alice (jeton ci)), tv.lan A (supprimé depuis) et 3 autres."),
    ).toBe("The change 12 cannot be undone, the configuration has changed since: nas.lan A (changed since by alice (token ci)), tv.lan A (deleted since) and 3 others.")
  })
  it("compte rendu d'import, joint par des virgules", () => {
    expect(list("12 enregistrements importés, 2 refusés (nas : adresse IP invalide), 1 non pris en charge")).toBe(
      "12 records imported, 2 refused (nas: invalid IP address), 1 not supported",
    )
    expect(list("mode direct sur eth0, clients réservés seulement")).toBe("direct mode on eth0, reserved clients only")
    expect(list("rien de connu, ici")).toBe("rien de connu, ici")
  })
  it("un nom choisi par l'utilisateur reste tel quel, un nom écrit par le serveur est traduit", () => {
    const names = makeServerText(serverNames)
    for (const s of ["domaine", "sam", "Passerelle", "serveurs DNS"]) expect(names.text(s)).toBe(s)
    expect(names.text("alice (jeton ci)")).toBe("alice (token ci)")
    expect(names.text("redirecteurs globaux")).toBe("global forwarders")
    expect(text("nas.lan A (modifié depuis par sam)")).toBe("nas.lan A (changed since by sam)")
  })
  it("texte inconnu, vide ou trop long : tel quel", () => {
    for (const s of ["", "connection reset by peer", "Texte jamais vu : oui", "zone inconnue : " + "x".repeat(6000)]) expect(text(s)).toBe(s)
  })
  it("reste rapide sur un texte fait exprès", () => {
    const start = performance.now()
    for (const s of ["lecture : ", "a : ", "nom invalide ; ", "x ; ", "refusé (", "le serveur a répondu 1 "]) {
      text(s.repeat(5000 / s.length))
      list(s.repeat(5000 / s.length))
    }
    expect(performance.now() - start).toBeLessThan(2000)
  })
  it("chaque message sans valeur est retrouvé, chaque message avec valeurs aussi", () => {
    for (const [fr, to] of Object.entries(server)) {
      const values = (s: string) => s.replace(/\{([nel]?)(\d+)\}/g, (_, k: string, i: string) => (k === "n" ? `4${i}` : `v${i}`))
      expect(text(values(fr)), fr).toBe(values(to))
    }
  })
})

describe("serverText", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.resetModules()
  })
  it("ne change rien en français", () => {
    expect(serverText("adresse IP invalide")).toBe("adresse IP invalide")
    expect(serverText(undefined)).toBeUndefined()
    expect(serverNotes("2 refusés, 1 non pris en charge")).toBe("2 refusés, 1 non pris en charge")
  })
  it("traduit les erreurs de l'API en anglais", async () => {
    vi.resetModules()
    vi.stubGlobal("localStorage", { getItem: () => "en" })
    vi.stubGlobal("window", { addEventListener: () => {} })
    vi.stubGlobal("document", { addEventListener: () => {} })
    vi.stubGlobal("fetch", () =>
      Promise.resolve(
        new Response(JSON.stringify({ type: "urn:leazone:validation", title: "Données invalides", status: 400, detail: "Vérifiez les champs.", errors: { address: "adresse IP invalide" } }), {
          status: 400,
          headers: { "Content-Type": "application/problem+json" },
        }),
      ),
    )
    const { api } = await import("@/api/client")
    const err = await api.get("/auth/session").catch((e: unknown) => e)
    expect(err).toMatchObject({ title: "Invalid data", detail: "Check the fields.", errors: { address: "Invalid IP address" } })
  })
})
