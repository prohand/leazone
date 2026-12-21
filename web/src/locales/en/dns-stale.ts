/* Expired cache entries served when the upstreams do not answer. */

export const dnsStale: Record<string, string> = {
  "cache périmé": "stale cache",
  "Cache périmé": "Stale cache",
  "Réponses périmées servies": "Stale answers served",
  "Réponses périmées en cas de panne": "Stale answers during an outage",
  "Répondre avec le cache périmé si Internet est coupé": "Answer from the stale cache when the Internet is down",
  "Quand les redirecteurs ne répondent pas, Leazone donne la dernière réponse connue, même si sa durée de vie est dépassée. Les noms bloqués le restent.":
    "When the forwarders do not answer, Leazone gives the last known answer, even past its lifetime. Blocked names stay blocked.",
  "Âge maximum d'une réponse périmée (secondes)": "Maximum age of a stale answer (seconds)",
  "Compté depuis la fin de sa durée de vie": "Counted from the end of its lifetime",
  "Les redirecteurs ne répondent pas : réponse gardée en cache, dont la durée de vie est dépassée.":
    "The forwarders do not answer: this answer was kept in the cache past its lifetime.",
}
