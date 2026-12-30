/* Cache renewal, order of the forwarders and DNS64. */

export const dnsOptions: Record<string, string> = {
  "Renouveler le cache avant expiration": "Renew the cache before it expires",
  "Un nom encore demandé à la fin de sa durée de vie est redemandé en arrière-plan : la réponse suivante est immédiate.":
    "A name still asked for at the end of its lifetime is asked again in the background: the next answer is immediate.",
  "Renouvelées à l'avance": "Renewed in advance",
  "Ordre des redirecteurs globaux": "Order of the global forwarders",
  "L'ordre de la liste": "The order of the list",
  "Le plus rapide d'abord": "The fastest first",
  "Leazone mesure chaque redirecteur toutes les 30 secondes et utilise le plus rapide. S'il ne répond pas, il passe au suivant. Les redirecteurs conditionnels gardent leur ordre.":
    "Leazone measures each forwarder every 30 seconds and uses the fastest. If it does not answer, it tries the next one. The conditional forwarders keep their order.",
  "Le premier de la liste est utilisé ; les suivants ne servent que s'il ne répond pas.":
    "The first one of the list is used; the next ones only serve if it does not answer.",
  "Le plus rapide d'abord :": "The fastest first:",
  "Leazone mesure chaque redirecteur toutes les 30 secondes et utilise le plus rapide. L'ordre de la liste ne compte pas.":
    "Leazone measures each forwarder every 30 seconds and uses the fastest. The order of the list does not matter.",
  "Serveurs DNS qui résolvent les noms externes. Si un redirecteur ne répond pas, Leazone passe au suivant.":
    "DNS servers that resolve external names. If a forwarder does not answer, Leazone tries the next one.",
  "moyenne {ms}": "average {ms}",
  "DNS64 : donner des adresses IPv6 aux serveurs en IPv4": "DNS64: give IPv6 addresses to IPv4 servers",
  "Pour un réseau d'appareils en IPv6 seul. Il faut aussi une passerelle NAT64 (souvent le routeur) qui utilise le même préfixe.":
    "For a network of IPv6-only devices. A NAT64 gateway (often the router) that uses the same prefix is needed too.",
  "Préfixe de la passerelle NAT64": "Prefix of the NAT64 gateway",
  "Le même que sur la passerelle. 64:ff9b::/96 ne mène qu'à Internet : pour joindre aussi vos appareils en IPv4 privé, utilisez un préfixe à vous.":
    "The same as on the gateway. 64:ff9b::/96 only leads to the Internet: to also reach your devices with a private IPv4 address, use a prefix of your own.",
  "Réseaux concernés (facultatif)": "Networks concerned (optional)",
  "Un réseau par ligne : ceux des appareils en IPv6 seul. Vide = tous les clients.": "One network per line: those of the IPv6-only devices. Empty = every client.",
  "Préfixe non valide (ex. : 64:ff9b::/96).": "Invalid prefix (e.g. 64:ff9b::/96).",
  "DNS64": "DNS64",
  "DNS64 : préfixe": "DNS64: prefix",
  "DNS64 : réseaux concernés": "DNS64: networks concerned",
  "ordre de la liste": "order of the list",
  "le plus rapide d'abord": "the fastest first",
}
