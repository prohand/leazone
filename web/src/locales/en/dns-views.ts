/* Views: different DNS answers per network. */

export const dnsViews: Record<string, string> = {
  "Vues : réponses selon le réseau": "Views: answers per network",
  "Une vue regroupe des réseaux (ex. : VPN). Dans une zone, un enregistrement A, AAAA ou CNAME peut être réservé à une vue : ses clients le reçoivent à la place de la réponse normale. Un client appartient à une seule vue, celle du réseau le plus précis.":
    "A view is a group of networks (e.g. VPN). In a zone, an A, AAAA or CNAME record can be limited to a view: its clients get it instead of the normal answer. A client belongs to one view only, the one with the most specific network.",
  "Modifier": "Edit",
  "Enregistrer": "Save",
  "Créer": "Create",
  "Créer une vue": "Create a view",
  "Modifier la vue": "Edit the view",
  "Aucune vue": "No view",
  "Tous les réseaux reçoivent les mêmes réponses.": "Every network gets the same answers.",
  "Réseaux": "Networks",
  "Enregistrements": "Records",
  "Supprimer cette vue ?": "Delete this view?",
  "Les réseaux de « {name} » recevront les réponses normales.": "The networks of \"{name}\" will get the normal answers.",
  "Vue supprimée.": "View deleted.",
  "Vue modifiée.": "View changed.",
  "Vue créée.": "View created.",
  "Les clients de ces réseaux reçoivent les enregistrements réservés à cette vue.":
    "The clients of these networks get the records limited to this view.",
  "Un réseau par ligne, en IPv4 ou IPv6. Ex. : 10.8.0.0/24": "One network per line, IPv4 or IPv6. E.g. 10.8.0.0/24",
  "Vue {name}": "View {name}",
  "Vu depuis l'IP (facultatif)": "Seen from the IP (optional)",
  "Réponse que recevrait ce client : sa vue, ses droits et son blocage. Vide = le serveur lui-même.":
    "Answer this client would get: its view, its rights and its blocking. Empty = the server itself.",
  "Clients concernés": "Clients",
  "Ces clients reçoivent les adresses de leur vue, jamais celles de tous les réseaux. Les autres clients ne voient pas cet enregistrement.":
    "These clients get the addresses of their view, never those of all networks. The other clients do not see this record.",
  "Un enregistrement réservé à une vue remplace celui-ci pour ses clients.": "A record limited to a view replaces this one for its clients.",
  "Tous les réseaux": "All networks",
  "Seulement pour les clients de cette vue": "Only for the clients of this view",
  "Vue": "View",
  "Vue DNS": "DNS view",
  "Vue DNS créée": "DNS view created",
  "Vue DNS modifiée": "DNS view changed",
  "Vue DNS supprimée": "DNS view deleted",
}
