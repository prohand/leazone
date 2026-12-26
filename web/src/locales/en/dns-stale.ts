/* Expired cache entries served when the upstreams do not answer. */

export const dnsStale: Record<string, string> = {
  "cache périmé": "stale cache",
  "Cache périmé": "Stale cache",
  "Réponses périmées servies": "Stale answers served",
  "Réponses périmées en cas de panne": "Stale answers during an outage",
  "Répondre avec le cache périmé si Internet est coupé": "Answer from the stale cache when the Internet is down",
  "Quand les redirecteurs ne répondent pas, Leazone donne la dernière réponse connue, même si sa durée de vie est dépassée. Les noms bloqués le restent.":
    "When the forwarders do not answer, Leazone gives the last known answer, even past its lifetime. Blocked names stay blocked.",
  "Refuser les adresses privées données par Internet": "Refuse private addresses given by the Internet",
  "Un nom d'Internet ne peut plus mener à un appareil du réseau local. Vos zones et les redirecteurs conditionnels ne sont pas concernés.":
    "A name of the Internet can no longer lead to a device of the local network. Your zones and the conditional forwarders are not concerned.",
  "Domaines qui gardent leurs adresses privées": "Domains that keep their private addresses",
  "Un domaine par ligne, sous-domaines compris. Ex. : plex.direct, ou votre domaine public s'il a des adresses internes.":
    "One domain per line, sub-domains included. E.g. plex.direct, or your public domain if it has internal addresses.",
  "Âge maximum d'une réponse périmée (secondes)": "Maximum age of a stale answer (seconds)",
  "Compté depuis la fin de sa durée de vie": "Counted from the end of its lifetime",
  "Les redirecteurs ne répondent pas : réponse gardée en cache, dont la durée de vie est dépassée.":
    "The forwarders do not answer: this answer was kept in the cache past its lifetime.",
  "DNS chiffré par TLS (DoT, port 853)": "DNS encrypted with TLS (DoT, port 853)",
  "Pour le « DNS privé » d'Android, par exemple. Réservé aux réseaux autorisés ci-dessous. Il faut un certificat HTTPS reconnu par les appareils.":
    "For the \"Private DNS\" of Android, for example. Only for the networks allowed below. The devices must trust the HTTPS certificate.",
  "DNS chiffré par HTTPS (DoH)": "DNS encrypted with HTTPS (DoH)",
  "Adresse à donner aux navigateurs : {url}. Mêmes réseaux et même certificat que ci-dessus.":
    "Address to give to the browsers: {url}. Same networks and same certificate as above.",
}
