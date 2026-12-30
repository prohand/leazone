/* CSV export of the logs, regular expressions of the manual lists. */

export const logExport: Record<string, string> = {
  "Rien à exporter pour ces filtres.": "Nothing to export for these filters.",
  "Export limité aux {n} entrées les plus récentes : choisissez une période plus courte pour avoir les autres.":
    "Export limited to the {n} most recent entries: choose a shorter period to get the others.",
  "Export impossible : {e}": "Export failed: {e}",
  "Arrêter ({n})": "Stop ({n})",
  "Nom du client": "Client name",
  "Latence (ms)": "Latency (ms)",
  "Relais": "Relay",
  "Domaine ou expression régulière": "Domain or regular expression",
  "Nom de domaine non valide (ex. : example.com). Une expression régulière s'écrit entre deux « / ».":
    "Invalid domain name (e.g. example.com). A regular expression is written between two \"/\".",
  "Expression régulière : entre deux « / », cherchée dans le nom entier. Ex. :":
    "Regular expression: between two \"/\", looked for in the whole name. E.g.",
}
