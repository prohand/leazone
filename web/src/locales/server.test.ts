import { describe, expect, it } from "vitest"
import { en } from "./en"
import { server } from "./en/server"
import { goTexts, type GoText } from "./go-messages"

/*
 * Every French text of internal/ (Go) has its English text in locales/en/server,
 * unless it never reaches the interface. A new message fails this test: add it
 * to server.ts, or here with the reason.
 */

/** Texts that the interface never shows: whole files, or functions of a file. */
const NOT_SHOWN: { file: string; funcs?: string[]; why: string }[] = [
  { file: "app/app.go", why: "start of the server and command line (its two texts for the interface are in server.ts all the same)" },
  { file: "config/config.go", why: "start of the server" },
  { file: "control/", why: "command line" },
  { file: "backup/backup.go", funcs: ["Summary"], why: "command line (the page has its own texts)" },
  { file: "witness/witness.go", funcs: ["ResolveKey"], why: "start of the witness" },
  { file: "witness/keys.go", funcs: ["loadKeys"], why: "start of the witness" },
  { file: "blocking/safesearch.go", why: "names of domains" },
  { file: "dnssrv/validate.go", why: "answers to DNS clients and logs" },
  { file: "dnssrv/iterative.go", why: "answers to DNS clients and logs" },
  { file: "notify/security.go", why: "alerts sent out (e-mail, webhook, ntfy, syslog)" },
  { file: "auth/easypassword.go", why: "list of common passwords" },
  { file: "notify/monitor.go", why: "alerts sent out (e-mail, webhook, ntfy, syslog)" },
]

/** Texts left out one by one: not shown, or pieces of a message whose whole forms are in server.ts. */
const EXCEPTIONS: Record<string, string> = {
  "créée depuis un bail": "description saved with the reservation: data of the user",
  "Le Chat (Mistral)": "name of a product",
  // dhcpsrv/handler.go: "refus d'adresse (DECLINE) ignorée : …", "libération ignorée : …"
  "ignorée : envoyée par une autre machine que celle du bail": "piece",
  "ignorée : l'appareil du bail répond encore à cette adresse": "piece",
  "ignorée : trop de vérifications en cours": "piece",
  "refus d'adresse (DECLINE) {0}{1}": "piece",
  "refus d'adresse (DECLINE) ": "piece",
  "libération {0}{1}": "piece",
  "libération ": "piece",
  "fin du bail {0} ": "piece",
  "la même machine a déjà la moitié des adresses de l'étendue": "piece",
  // dnsconf/records.go: "ligne {0} ignorée (trop longue) : {1}"
  "ligne {0} ignorée{1} : {2}": "piece",
  " (trop longue)": "piece",
  // history/undo.go: "Impossible d'annuler la modification {0}, … : {l1} et {n2} autres.", "{0} (modifié depuis par {1})"
  "Impossible d'annuler la modification {0}, la configuration a changé depuis : {1}{2}.": "piece",
  " et {0} autres": "piece",
  "créé de nouveau": "piece",
  " par {0}": "piece",
  // importer/technitium: reports joined by commas (serverNotes)
  ", {0} non pris en charge": "piece",
  ", {0} enregistrements désactivés dans Technitium non importés": "piece",
  ", {0} noms de baux DHCP non importés (chaque appareil retrouve le sien avec son bail Leazone)": "piece",
  ", {0} refusés": "piece",
  " (désactivé dans Technitium)": "piece",
  "autres enregistrements de cette zone non importés ({0}), à recréer dans une zone DNS : ": "piece",
  // witness/witness.go: "ce nœud n'a pas toutes les modifications validées : …"
  ". Si ce témoin servait un autre cluster, effacez sa mémoire (README, « Clé du témoin »)": "piece",
  // written in files
  "# Sauvegarde Leazone du {0} (nœud {1}).\n# Restauration : Paramètres > Sauvegarde, ou « leazone restore <fichier> ».\n# Le contenu est chiffré ; sans le mot de passe ce fichier ne peut pas être restauré.\n":
    "backup file",
  "; Zone {0} exportée par Leazone le {1}\n$ORIGIN {2}\n$TTL {3}\n": "exported file",
  "; Clés DNSSEC de la zone {0}, exportées par Leazone le {1}\n": "exported file",
  "; CONFIDENTIEL : ce fichier contient les clés privées.\n": "exported file",
  "Test de Leazone : ce fichier peut être supprimé.\n": "test file of a backup destination",
  // sent to DNS clients, or logged
  "recherche sécurisée forcée par Leazone": "DNS answer",
  "les redirecteurs ne répondent pas": "DNS answer",
  "bloqué par Leazone": "DNS answer",
  "adresse privée donnée par un serveur d'Internet": "DNS answer",
  "DNS: aucun redirecteur n'a répondu": "log",
  "DNS: résolution récursive impossible": "log",
  // alerts sent out (e-mail, webhook, ntfy, syslog)
  "[Leazone] Résolu : {0}": "alert",
  "Résolu : {0}": "alert",
  "{0}\n\nNœud : {1}\nDate : {2}\nÉvénement : {3}\n": "alert",
  "\n(Non délivré avant, le {0} : « {1} »": "alert",
  " et {0} autres messages": "alert",
  "{0}\n(Alerte du {1}, envoyée en retard.)": "alert",
  "Test de notification Leazone": "alert",
  "Ce message de test confirme que le canal « {0} » fonctionne.": "alert",
  " (pour {0})": "alert",
}

const files = import.meta.glob(["../../../internal/**/*.go", "!../../../internal/**/*_test.go"], {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>

const FRENCH =
  /[éèàçêùîôœâûÉÀÊ«»]| : |(?<!\p{L})(?:[ldnsc]|qu)'\p{L}|(?<![\p{L}\p{N}_.])(?:le|la|les|de|du|des|un|une|est|sont|pas|ou|et|par|pour|sur|avec|sans|doit|non|au|aux|ce|cette|ces|en|trop|plus|moins|aucun|aucune|hors|entre|que|qui|ne|il|elle|votre|vos|invalide|invalides|inconnu|inconnue|vide|manquant|manquante|absent|absente|introuvable|impossible|obligatoire|attendu|attendue|maximum|requis|requise|serveurs?|adresses?|fichier|jeton|liste|jamais|partout|promotion|rebascule|connexion|enregistrements|heure|redirecteurs|disque|nouveau|nouvelle)(?![\p{L}\p{N}_])/iu
const SQL = /^\s*(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|PRAGMA|WHERE|ORDER|AND|OR|FROM|JOIN)\b/
/** Host names, hashes, dates ("sha256-…=", "disney-plus.net", "02/01/2006 à 15:04"). */
const DATA = /^(?:[\w./+='-]*[./+=-][\w./+='-]*|02\/01\/2006 .*)$/
const LOG = /(?:^|\.)(?:Info|Warn|Error|Debug)$/
const DATABASE = /(?:Context|\.Exec|\.Query|\.QueryRow)$/

/** Same text whatever the kind of its values: {e0} = {n0} = {0}. */
const plain = (s: string) => s.replace(/\{[nel]?(\d+)\}/g, "{$1}")

const shown = (t: GoText) => !NOT_SHOWN.some((x) => t.file.startsWith(x.file) && (!x.funcs || x.funcs.includes(t.func)))
const french = (t: GoText) => /\p{L}{2}/u.test(t.text) && !DATA.test(t.text) && FRENCH.test(t.text) && !SQL.test(t.text) && !LOG.test(t.call) && !DATABASE.test(t.call)

const texts = Object.entries(files)
  .flatMap(([file, code]) => goTexts(file.replace(/^.*\/internal\//, ""), code))
  .filter((t) => shown(t) && french(t))

describe("messages du serveur", () => {
  const keys = new Map(Object.keys(server).map((k) => [plain(k), k]))

  it("chaque message du code Go a son texte anglais", () => {
    expect(texts.length).toBeGreaterThan(500)
    const missing = texts.filter((t) => !keys.has(plain(t.text)) && !(t.text in en) && !(plain(t.text) in EXCEPTIONS))
    expect(missing.map((t) => `${t.file}:${t.line} ${JSON.stringify(t.text)}`)).toEqual([])
  })

  it("la cause d'une erreur (%w, err.Error()) est traduite à son tour : {e0}", () => {
    const wrong = texts.filter((t) => [...t.text.matchAll(/\{e(\d+)\}/g)].some((m) => !(keys.get(plain(t.text)) ?? t.text).includes(`{e${m[1]}}`)))
    expect(wrong.map((t) => `${t.file}:${t.line} ${t.text}`)).toEqual([])
  })

  it("chaque exception sert encore", () => {
    const all = new Set(texts.map((t) => plain(t.text)))
    expect(Object.keys(EXCEPTIONS).filter((k) => !all.has(k))).toEqual([])
  })
})
