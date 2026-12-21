/* DNSSEC pages. */

export const dnssecPages: Record<string, string> = {
  // states
  "signée": "signed",
  "non signée": "not signed",
  "DS en attente": "DS pending",
  "publiée": "published",
  "active": "active",
  "retirée": "retired",
  "algorithme {n}": "algorithm {n}",

  // list
  "Algorithme": "Algorithm",
  "Preuve d'absence": "Proof of absence",
  "Prochain changement de ZSK": "Next ZSK change",
  "Signature des zones : les résolveurs qui valident peuvent vérifier que les réponses viennent bien de vous.":
    "Zone signing: resolvers that validate can check that the answers really come from you.",
  "Validation des réponses des redirecteurs :": "Validation of the answers from forwarders:",
  "activée": "enabled",
  "désactivée": "disabled",
  "Aucune zone directe": "No forward zone",
  "DNSSEC signe les zones directes (ex. : maison.lan). Créez-en une d'abord.": "DNSSEC signs forward zones (e.g. home.lan). Create one first.",
  "Rechercher une zone…": "Search for a zone…",

  // one zone
  "Nouvelle KSK créée. Donnez le nouveau DS à votre registrar.": "New KSK created. Give the new DS to your registrar.",
  "Changement de ZSK lancé.": "ZSK change started.",
  "Merci ! L'ancienne clé sera retirée.": "Thank you! The old key will be retired.",
  "Signature arrêtée.": "Signing stopped.",
  "Clés exportées. Gardez ce fichier en lieu sûr : il contient les clés privées.":
    "Keys exported. Keep this file in a safe place: it contains the private keys.",
  "Export impossible": "Could not export",
  "Zone introuvable": "Zone not found",
  "Elle a peut-être été supprimée, ou ce n'est pas une zone directe.": "It may have been deleted, or it is not a forward zone.",
  "prochaine ZSK {d}": "next ZSK {d}",
  "Enregistrements": "Records",
  "Cette zone n'est pas signée": "This zone is not signed",
  "Leazone crée les clés, signe la zone et la re-signe à chaque changement. Les clés sont copiées (chiffrées) sur l'autre nœud. Vous donnerez ensuite un enregistrement DS à votre registrar.":
    "Leazone creates the keys, signs the zone and signs it again after each change. The keys are copied (encrypted) to the other node. You will then give a DS record to your registrar.",
  "Signer la zone": "Sign the zone",
  "Nouveau DS à publier": "New DS to publish",
  "Une nouvelle KSK attend son DS. Donnez le DS ci-dessous à votre registrar, attendez qu'il soit en ligne, puis confirmez.":
    "A new KSK is waiting for its DS. Give the DS below to your registrar, wait until it is online, then confirm.",
  "J'ai publié le DS": "I published the DS",
  "Enregistrement DS": "DS record",
  "À donner à votre registrar (bureau d'enregistrement). Tant que le DS n'est pas publié, la zone reste valide mais non sécurisée.":
    "Give it to your registrar (where you bought the domain). Until the DS is published, the zone stays valid but not secured.",
  "Pas encore de DS : les clés sont en cours de création.": "No DS yet: the keys are being created.",
  "Copier le DS": "Copy the DS",
  "Clés": "Keys",
  "La KSK signe les clés et correspond au DS. La ZSK signe les enregistrements et change toute seule régulièrement.":
    "The KSK signs the keys and matches the DS. The ZSK signs the records and changes by itself regularly.",
  "Changer la ZSK": "Change the ZSK",
  "Changer la KSK": "Change the KSK",
  "Exporter les clés": "Export the keys",
  "Arrêter la signature": "Stop signing",
  "Seul un administrateur peut changer les clés.": "Only an administrator can change the keys.",
  "Changer la ZSK maintenant ?": "Change the ZSK now?",
  "Une nouvelle clé de signature est publiée puis prend le relais. Rien à faire chez le registrar. Ce changement est aussi fait automatiquement.":
    "A new signing key is published, then takes over. Nothing to do at the registrar. This change is also made automatically.",
  "Changer la KSK ?": "Change the KSK?",
  "Une nouvelle KSK est créée, avec un nouveau DS. Vous devrez donner ce nouveau DS à votre registrar, puis cliquer sur « J'ai publié le DS ». L'ancienne clé reste active jusque-là.":
    "A new KSK is created, with a new DS. You will have to give this new DS to your registrar, then click \"I published the DS\". The old key stays active until then.",
  "Arrêter la signature de {name} ?": "Stop signing {name}?",
  "Retirez d'abord le DS chez le registrar, sinon la zone devient injoignable pour les résolveurs qui valident.":
    "First remove the DS at the registrar, otherwise the zone becomes unreachable for resolvers that validate.",

  // keys
  "Aucune clé.": "No key.",
  "Créée": "Created",
  "Active depuis": "Active since",
  "Retrait": "Retirement",
  "Copier la DNSKEY": "Copy the DNSKEY",

  // sign a zone
  "Zone signée. Donnez maintenant le DS à votre registrar.": "Zone signed. Now give the DS to your registrar.",
  "Signer {name}": "Sign {name}",
  "Les valeurs recommandées conviennent dans presque tous les cas.": "The recommended values suit almost every case.",
  "ECDSA P-256 (recommandé)": "ECDSA P-256 (recommended)",
  "Compris par tous les résolveurs.": "Understood by all resolvers.",
  "Plus récent et plus compact, mais pas encore compris partout.": "Newer and more compact, but not yet understood everywhere.",
  "Preuve d'absence d'un nom": "Proof that a name does not exist",
  "NSEC3 (recommandé)": "NSEC3 (recommended)",
  "Cache la liste des noms de la zone.": "Hides the list of names in the zone.",
  "Plus simple, mais permet de lister tous les noms de la zone.": "Simpler, but lets anyone list all the names in the zone.",
}
