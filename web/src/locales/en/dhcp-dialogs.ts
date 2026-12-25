/* DHCP: scope dialog, network boot, reservation dialog and import, address map (pages/dhcp). */

export const dhcpDialogs: Record<string, string> = {
  // scope: checks
  "Réseau IPv4 non valide (ex. : 192.168.20.0/24).": "Invalid IPv4 network (e.g. 192.168.20.0/24).",
  "Préfixe entre /{min} et /{max}.": "Prefix between /{min} and /{max}.",
  "Adresse IPv4 non valide.": "Invalid IPv4 address.",
  "Ni l'adresse du réseau, ni celle de broadcast.": "Neither the network address nor the broadcast address.",
  "Hors du réseau {n}.": "Outside the network {n}.",
  "La fin doit être après le début.": "The end must be after the start.",
  "Plage trop grande ({n} adresses au plus).": "Range too large (at most {n} addresses).",
  "Adresses IPv4 attendues.": "IPv4 addresses expected.",
  "L'exclusion doit être dans la plage.": "The exclusion must be inside the range.",
  "Durée positive.": "Must be more than zero.",
  "Au moins 1 minute.": "At least 1 minute.",
  "365 jours au plus.": "At most 365 days.",
  "La passerelle ne peut pas être l'adresse du réseau ni celle de broadcast.": "The gateway cannot be the network address or the broadcast address.",
  "La passerelle doit être dans le réseau.": "The gateway must be inside the network.",
  "La passerelle est dans la plage distribuée : ajoutez une exclusion.": "The gateway is inside the range given to clients: add an exclusion.",
  "Nom de domaine non valide.": "Invalid domain name.",
  "Choisissez l'interface du VLAN, ou désactivez le mode direct.": "Choose the interface of the VLAN, or turn off direct mode.",
  "Nom de domaine non valide (ex. : invites.lan).": "Invalid domain name (e.g. guests.lan).",
  "Indiquez le domaine DNS (ou le domaine de l'étendue), ou désactivez l'enregistrement dans le DNS.":
    "Enter the DNS domain (or the domain of the scope), or turn off the registration in the DNS.",
  "Entre 1 et 100.": "Between 1 and 100.",
  "Corrigez les champs en rouge.": "Correct the fields in red.",

  // scope: general
  "Étendue modifiée.": "Scope changed.",
  "Étendue « {name} » créée.": "Scope \"{name}\" created.",
  "Zones inverses : {z}": "Reverse zones: {z}",
  "Zone inverse : {z}": "Reverse zone: {z}",
  "Modifier « {name} »": "Edit \"{name}\"",
  "Plage d'adresses que Leazone distribue sur un réseau, avec les réglages envoyés aux clients.":
    "Range of addresses that Leazone hands out on a network, with the settings sent to clients.",
  "20 - Invités": "20 - Guests",
  "Un nom de VLAN est créé s'il n'existe pas.": "A VLAN name is created if there is none.",
  "Autre numéro…": "Other number…",
  "Étendue activée": "Scope enabled",
  "Désactivée : Leazone ne répond plus aux clients de ce réseau.": "Disabled: Leazone no longer answers the clients of this network.",
  "Créer l'étendue": "Create the scope",

  // scope: network
  "Adresses que les clients peuvent recevoir.": "Addresses that clients can get.",
  "{n} adresses utilisables.": "{n} usable addresses.",
  "Ex. : 192.168.20.0/24": "E.g. 192.168.20.0/24",
  "Proposer {a} – {b}": "Suggest {a} – {b}",
  "Adresses de la plage à ne jamais donner (ex. : imprimantes en IP fixe).":
    "Addresses of the range that must never be given (e.g. printers with a fixed IP).",
  "Exclusion {n} : début": "Exclusion {n}: start",
  "Exclusion {n} : fin": "Exclusion {n}: end",
  "Retirer l'exclusion": "Remove the exclusion",
  "Ajouter une exclusion": "Add an exclusion",

  // scope: options
  "Réglages envoyés aux clients avec leur adresse.": "Settings sent to clients with their address.",
  "Le routeur du réseau.": "The router of the network.",
  "Dans la plage distribuée : à exclure.": "Inside the range given to clients: exclude it.",
  "Exclure {ip}": "Exclude {ip}",
  "Les clients renouvellent à mi-parcours.": "Clients renew halfway through.",
  "Unité de la durée": "Unit of the lease time",
  "secondes": "seconds",
  "minutes": "minutes",
  "heures": "hours",
  "En général l'adresse de Leazone sur ce réseau.": "Usually the address of Leazone on this network.",
  "Ajouter un serveur DNS": "Add a DNS server",
  "Facultatif : serveurs d'heure.": "Optional: time servers.",
  "Ajouter un serveur NTP": "Add an NTP server",
  "Suffixe donné aux clients (option 15).": "Suffix given to clients (option 15).",
  "invites.lan": "guests.lan",
  "Options personnalisées": "Custom options",
  "Pour les options non prévues ci-dessus. Ex. : 66 = serveur TFTP (texte), 67 = fichier de démarrage (texte), 150 = TFTP Cisco (IP). Valeurs : listes séparées par des virgules, hexadécimal en octets (01:02:0a).":
    "For the options not covered above. E.g. 66 = TFTP server (text), 67 = boot file (text), 150 = Cisco TFTP (IP). Values: lists separated by commas, hexadecimal in bytes (01:02:0a).",

  // scope: network boot
  "Démarrage réseau (PXE)": "Network boot (PXE)",
  "Pour les postes qui démarrent sur le réseau. Les classes donnent un fichier différent selon le client (BIOS, UEFI, iPXE…) : la première qui correspond gagne.":
    "For computers that boot from the network. Classes give a different file depending on the client (BIOS, UEFI, iPXE…): the first one that matches wins.",
  "Une classe reconnaît un client par ce qu'il envoie (options 60, 77, 93 ou début de MAC) et remplace pour lui le serveur, le fichier et les options de l'étendue.":
    "A class recognises a client by what it sends (options 60, 77, 93 or start of the MAC) and replaces the server, the file and the options of the scope for it.",

  // scope: service mode
  "Mode de service": "Service mode",
  "Mode obtenu :": "Resulting mode:",
  "Direct": "Direct",
  "Leazone a une patte dans le VLAN et répond lui-même sur cette interface.": "Leazone is connected to the VLAN and answers by itself on this interface.",
  "Choisir une interface…": "Choose an interface…",
  "{name} (absente de l'hôte)": "{name} (missing from the host)",
  "aucune IPv4": "no IPv4",
  "dans le réseau": "in the network",
  "{name} n'a pas d'adresse dans {net} : donnez-lui une IP de ce réseau sur l'hôte, sinon les clients ne recevront rien.":
    "{name} has no address in {net}: give it an IP of this network on the host, otherwise clients will get nothing.",
  "Le DHCP est désactivé sur {name}. Activez-le dans": "DHCP is disabled on {name}. Enable it in",
  "Le routeur du VLAN relaie les demandes vers Leazone (ip helper-address).": "The router of the VLAN relays the requests to Leazone (ip helper-address).",
  "Facultatif : relais de confiance. Ajoutez un relais dont l'adresse (giaddr) est hors du réseau de l'étendue, ou l'adresse depuis laquelle il envoie si Journaux > DHCP le dit refusé. Les options 82.5 et 118 ne sont suivies que pour ces relais.":
    "Optional: trusted relays. Add a relay whose address (giaddr) is outside the network of the scope, or the address it sends from if Logs > DHCP says that it is refused. Options 82.5 and 118 are only followed for these relays.",
  "Ajouter un agent relais": "Add a relay agent",
  "Sans mode direct ni relais, l'étendue ne sert aucun client.": "Without direct mode or a relay, the scope serves no client.",

  // scope: automatic DNS
  "DNS automatique": "Automatic DNS",
  "Les clients reçoivent un nom dans le DNS, ex. : pc-marie.invites.lan.": "Clients get a name in the DNS, e.g. pc-mary.guests.lan.",
  "Enregistrer les clients dans le DNS": "Register clients in the DNS",
  "Vide : suit le domaine de l'étendue. La zone est créée si besoin.": "Empty: follows the domain of the scope. The zone is created if needed.",
  "Obligatoire. La zone est créée si besoin.": "Required. The zone is created if needed.",
  "Les zones inverses": "The reverse zones",
  "La zone inverse": "The reverse zone",
  "sont créées automatiquement avec l'étendue.": "are created automatically with the scope.",
  "est créée automatiquement avec l'étendue.": "is created automatically with the scope.",

  // scope: advanced
  "Avancé": "Advanced",
  "Seuls les appareils qui ont une réservation reçoivent une adresse. Les autres sont ignorés (visible dans les journaux DHCP).":
    "Only devices with a reservation get an address. The others are ignored (visible in the DHCP logs).",
  "Aucune réservation dans cette étendue pour l'instant : aucun appareil ne recevra d'adresse.": "No reservation in this scope yet: no device will get an address.",
  "Ping avant attribution": "Ping before assigning",
  "Vérifie qu'aucun appareil n'utilise déjà l'adresse avant de la donner (300 ms de plus).":
    "Checks that no device already uses the address before giving it (300 ms more).",
  "Le ping ne fonctionne pas sur ce serveur : il manque la capacité NET_RAW. Le réglage est gardé mais sans effet.":
    "Ping does not work on this server: the NET_RAW capability is missing. The setting is kept but has no effect.",
  "La carte du VLAN passe en rouge au-delà de ce remplissage.": "The VLAN card turns red above this usage.",

  // custom options
  "Code entre 1 et 254.": "Code between 1 and 254.",
  "Option en double.": "Duplicate option.",
  "Option": "Option",
  "Code": "Code",
  "{label} {n} : code": "{label} {n}: code",
  "{label} {n} : type": "{label} {n}: type",
  "{label} {n} : valeur": "{label} {n}: value",
  "Retirer l'option": "Remove the option",
  "Ajouter une option": "Add an option",

  // boot server and file
  "127 caractères au plus, sans accents.": "At most 127 characters, without accents.",
  "Serveur TFTP ou HTTP qui fournit le fichier (champ siaddr). Vide : ce serveur.":
    "TFTP or HTTP server that provides the file (siaddr field). Empty: this server.",
  "Nom du fichier (champ file, et option 67 si le client la demande).": "Name of the file (file field, and option 67 if the client asks for it).",

  // client classes
  "BIOS (PC classique)": "BIOS (standard PC)",
  "UEFI 32 bits": "32-bit UEFI",
  "UEFI x64 par HTTP": "UEFI x64 over HTTP",
  "UEFI ARM64 par HTTP": "UEFI ARM64 over HTTP",
  "32 classes au plus.": "At most 32 classes.",
  "Nom obligatoire (64 caractères au plus).": "Name required (at most 64 characters).",
  "Une autre classe porte ce nom.": "Another class has this name.",
  "Début d'adresse MAC, ex. : 00:11:22.": "Start of a MAC address, e.g. 00:11:22.",
  "Choisissez au moins un critère.": "Choose at least one criterion.",
  "La classe ne change rien : indiquez au moins un fichier, un serveur ou une option.":
    "The class changes nothing: enter at least a file, a server or an option.",
  "BIOS et UEFI avec iPXE (conseillé)": "BIOS and UEFI with iPXE (recommended)",
  "iPXE déjà chargé : script ; BIOS : undionly.kpxe ; UEFI x64 : ipxe.efi": "iPXE already loaded: script; BIOS: undionly.kpxe; UEFI x64: ipxe.efi",
  "iPXE (déjà chargé)": "iPXE (already loaded)",
  "PXE BIOS seul": "PXE BIOS only",
  "PXE UEFI x64 seul": "PXE UEFI x64 only",
  "snp.efi (iPXE pour ARM64)": "snp.efi (iPXE for ARM64)",
  "Démarrage HTTP UEFI": "UEFI HTTP boot",
  "Fichier donné par une adresse web": "File given by a web address",
  "Préréglage PXE": "PXE preset",
  "Serveur de démarrage (TFTP / HTTP)": "Boot server (TFTP / HTTP)",
  "Adresse du serveur qui fournit les fichiers iPXE.": "Address of the server that provides the iPXE files.",
  "Les classes sont ajoutées à la fin de la liste : vérifiez les noms de fichiers.": "The classes are added at the end of the list: check the file names.",
  "Monter la classe": "Move the class up",
  "Descendre la classe": "Move the class down",
  "Retirer la classe": "Remove the class",
  "Le client doit envoyer (tous les critères remplis) :": "The client must send (all the criteria filled in):",
  "Classe fournisseur (60)": "Vendor class (60)",
  "Début du texte, ex. : PXEClient.": "Start of the text, e.g. PXEClient.",
  "Classe utilisateur (77)": "User class (77)",
  "Ex. : iPXE.": "E.g. iPXE.",
  "Début de MAC": "Start of the MAC",
  "Facultatif, ex. : 00:11:22.": "Optional, e.g. 00:11:22.",
  "Architecture (93)": "Architecture (93)",
  "Il reçoit à la place des réglages de l'étendue :": "Instead of the scope settings, it gets:",
  "Vide : celui de l'étendue.": "Empty: the one of the scope.",
  "Ajouter une classe": "Add a class",

  // reservation
  "Réservation modifiée.": "Reservation changed.",
  "{ip} réservée.": "{ip} reserved.",
  "Choisissez une étendue.": "Choose a scope.",
  "Adresse MAC non valide (ex. : aa:bb:cc:dd:ee:ff).": "Invalid MAC address (e.g. aa:bb:cc:dd:ee:ff).",
  "Identifiant en hexadécimal (ex. : 01:aa:bb:cc:dd:ee:ff).": "Identifier in hexadecimal (e.g. 01:aa:bb:cc:dd:ee:ff).",
  "L'adresse doit être dans {n} (ni l'adresse du réseau, ni le broadcast).": "The address must be in {n} (not the network address, nor the broadcast).",
  "C'est l'adresse de la passerelle.": "This is the address of the gateway.",
  "Lettres, chiffres et tirets seulement (ex. : imprimante-rdc).": "Only letters, digits and hyphens (e.g. printer-ground-floor).",
  "Déjà réservée pour {n}.": "Already reserved for {n}.",
  "Cette adresse est en conflit sur le réseau (un appareil l'utilise sans bail).":
    "This address is in conflict on the network (a device uses it without a lease).",
  "Utilisée en ce moment par {n}. Cet appareil la perdra à son prochain renouvellement.":
    "In use right now by {n}. This device will lose it at its next renewal.",
  "Dans {net}. Plage dynamique : {a} – {b}. Une adresse hors de la plage évite toute confusion.":
    "In {net}. Dynamic range: {a} – {b}. An address outside the range avoids any confusion.",
  "Choisissez d'abord l'étendue.": "Choose the scope first.",
  "Modifier la réservation": "Edit the reservation",
  "Un appareil reçoit toujours la même adresse IP.": "A device always gets the same IP address.",
  "Choisir une étendue": "Choose a scope",
  "Identifier l'appareil par": "Identify the device by",
  "Identifiant client (option 61)": "Client identifier (option 61)",
  "L'appareil est reconnu par son adresse MAC ou par son identifiant client.": "The device is recognised by its MAC address or by its client identifier.",
  "Tous les formats sont acceptés : aa-bb-cc…, AABBCC…": "All formats are accepted: aa-bb-cc…, AABBCC…",
  "En hexadécimal, tel qu'envoyé par l'appareil.": "In hexadecimal, as sent by the device.",
  "Cette adresse est dans la plage dynamique : elle ne sera plus donnée à d'autres.":
    "This address is in the dynamic range: it will no longer be given to others.",
  "Prochaine IP libre": "Next free IP",
  "Plus aucune adresse libre dans ce réseau.": "No free address left in this network.",
  "Aucune adresse libre hors de la plage dynamique.": "No free address outside the dynamic range.",
  "Nom d'hôte (facultatif)": "Host name (optional)",
  "Utilisé pour le nom DNS automatique.": "Used for the automatic DNS name.",
  "imprimante-rdc": "printer-ground-floor",
  "Description (facultatif)": "Description (optional)",
  "Imprimante du rez-de-chaussée": "Ground floor printer",
  "Démarrage réseau et options (facultatif)": "Network boot and options (optional)",
  "Pour cet appareil seulement : remplace les réglages de l'étendue et de sa classe (ex. : un autre fichier de démarrage).":
    "For this device only: replaces the settings of the scope and of its class (e.g. another boot file).",
  "Vide : celui de l'étendue ou de la classe.": "Empty: the one of the scope or of the class.",
  "Réserver": "Reserve",

  // import of reservations
  "à modifier": "to change",
  "inchangée": "unchanged",
  "inchangées": "unchanged",
  "réservation créée": "reservation created",
  "réservations créées": "reservations created",
  "modifiée": "changed",
  "modifiées": "changed",
  "erreurs": "errors",
  "Fichier trop gros (900 Ko au plus) : découpez-le en plusieurs imports.": "File too large (at most 900 KB): split it into several imports.",
  "Importer des réservations": "Import reservations",
  "Fichier CSV avec une ligne d'en-tête. Colonnes : scope (nom de l'étendue) ou network, mac, ip, hostname, description, clientId (facultatif). Séparateur « ; » ou « , ». Une colonne absente du fichier ne change rien aux réservations existantes. Astuce : exportez d'abord pour obtenir un modèle.":
    "CSV file with a header row. Columns: scope (name of the scope) or network, mac, ip, hostname, description, clientId (optional). Separator \";\" or \",\". A column missing from the file leaves existing reservations unchanged. Tip: export first to get a template.",
  "Contenu": "Content",
  "Vous pouvez aussi coller le contenu ici.": "You can also paste the content here.",
  "Étendue par défaut": "Default scope",
  "Pour les lignes sans colonne scope ni network.": "For rows without a scope or network column.",
  "Aucune (colonne obligatoire)": "None (column required)",
  "Rien n'est enregistré tant qu'une ligne est en erreur : corrigez le fichier puis vérifiez à nouveau.":
    "Nothing is saved as long as a row has an error: correct the file, then check again.",
  "Ligne": "Row",
  "MAC / identifiant": "MAC / identifier",
  "{n} premières lignes affichées sur {total}.": "First {n} rows shown out of {total}.",
  "Importer {n} réservations": "Import {n} reservations",
  "Importer 1 réservation": "Import 1 reservation",
  "Rien à importer": "Nothing to import",

  // address map
  "{name} · carte": "{name} · map",
  "Étendue introuvable ou réseau illisible.": "Scope not found, or unreadable network.",
  "Carte · {name}": "Map · {name}",
  "· {a} / {b} utilisées ({p})": "· {a} / {b} used ({p})",
  "IP, MAC, nom…": "IP, MAC, name…",
  "Chercher dans la carte": "Search in the map",
  "Légende (cliquer pour filtrer)": "Legend (click to filter)",
  "Réseau très grand : seules les {n} premières adresses de la plage sont dessinées.":
    "Very large network: only the first {n} addresses of the range are drawn.",
  "Survolez ou cliquez une case pour voir son détail.": "Hover over or click a cell to see its details.",
  "· réservée": "· reserved",
  "Fin du bail": "Lease end",
  "Hors de la plage distribuée : bonne place pour une IP fixe.": "Outside the range given to clients: a good place for a fixed IP.",
  "Une autre machine répond sur cette adresse, ou un client l'a refusée. Elle est mise de côté un moment.":
    "Another machine answers on this address, or a client declined it. It is set aside for a while.",
}
