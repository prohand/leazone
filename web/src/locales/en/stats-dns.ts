/* Statistics: the page itself and its DNS tab (pages/stats). */

export const statsDns: Record<string, string> = {
  // page
  "ce nœud ({n})": "this node ({n})",
  "tout le cluster ({n})": "the whole cluster ({n})",
  "nœuds": "nodes",
  "le nœud {n}": "the node {n}",
  "· une valeur par jour · historique gardé": "· one value per day · history kept for",
  "· une valeur par heure · historique gardé": "· one value per hour · history kept for",
  ", données depuis le {d}": ", data since {d}",
  " · ▲▼ : écart avec les {p} d'avant": " · ▲▼: change from the previous {p}",
  "DNS et DHCP sur une période.": "DNS and DHCP over a period.",
  "Tout le cluster": "Whole cluster",
  " (ce nœud)": " (this node)",
  "Statistiques indisponibles": "Statistics unavailable",
  "Nouvel essai dans une minute.": "Retrying in a minute.",
  "Statistiques incomplètes": "Incomplete statistics",
  "Les chiffres ci-dessous ne comptent pas ce nœud.": "The figures below do not include this node.",
  "Journal des requêtes DNS désactivé": "DNS query log disabled",
  "Les noms de domaines et de clients ne sont pas enregistrés : les classements ne couvrent que les dernières 24 heures. Les compteurs, eux, couvrent toute la période.":
    "Domain and client names are not recorded: the rankings only cover the last 24 hours. The counters cover the whole period.",
  "Pas encore de données sur cette période. Le serveur enregistre les statistiques heure par heure, au fil des requêtes.":
    "No data in this period yet. The server records the statistics hour by hour, as queries come in.",

  // key figures
  "{r} /s en moyenne": "{r} /s on average",
  "Pic horaire": "Busiest hour",
  "heure du {d}": "hour of {d}",
  "pas de données": "no data",
  "local {l} · redirecteurs {f}": "local {l} · forwarders {f}",
  "nom inexistant": "name that does not exist",
  "noms inexistants": "names that do not exist",
  "Échecs": "Failures",
  "médiane · 95 % sous {v}": "median · 95% under {v}",
  "médiane": "median",

  // charts
  "Zones locales": "Local zones",
  "Refusées / erreurs": "Refused / errors",
  "Requêtes par origine de la réponse": "Queries by origin of the answer",
  "Une valeur par jour. Survol ou flèches du clavier pour le détail.": "One value per day. Hover or use the arrow keys for details.",
  "Une valeur par heure. Survol ou flèches du clavier pour le détail.": "One value per hour. Hover or use the arrow keys for details.",
  "Requêtes DNS par origine de la réponse": "DNS queries by origin of the answer",
  "Codes de réponse": "Response codes",
  "Sur la période": "Over the period",
  "requêtes": "queries",
  "Types de requêtes": "Query types",
  "Médiane et 95 % des réponses, toutes origines": "Median and 95% of the answers, all origins",
  "Médiane": "Median",
  "Temps de réponse DNS": "DNS response time",
  "Requêtes par type": "Queries by type",
  "Les types les plus fréquents, une valeur par jour.": "The most frequent types, one value per day.",
  "Les types les plus fréquents, une valeur par heure.": "The most frequent types, one value per hour.",
  "Relevé chaque minute : disponibilité et temps de la dernière réponse.": "Sampled every minute: availability and time of the last answer.",
  "Par jour": "Per day",
  "Par heure": "Per hour",
  "Autres": "Others",
  "Requêtes DNS par type": "DNS queries by type",

  // rankings
  "Top domaines": "Top domains",
  "Top clients": "Top clients",
  "Avec le nom du bail DHCP actif": "With the name of the active DHCP lease",
  "Top bloqués": "Top blocked",
}
