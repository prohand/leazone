/* DNSSEC pages. */

export const dnssecPages: Record<string, string> = {
  // states
  "signée": "signed",
  "non signée": "not signed",
  "DS en attente": "DS pending",
  "publiée": "published",
  "active": "active",
  "retirée": "retired",
  "signe, non publiée": "signs, not published",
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

  // change of algorithm
  "{alg} n'est plus conseillé": "{alg} is no longer recommended",
  "Le NIST demande d'abandonner les courbes de moins de 384 bits avant la fin de 2027. Leazone peut passer cette zone à ECDSA P-384 sans coupure.":
    "NIST asks to drop the curves under 384 bits before the end of 2027. Leazone can move this zone to ECDSA P-384 without interruption.",
  "Passer à P-384": "Move to P-384",
  "Passer {name} à ECDSA P-384 ?": "Move {name} to ECDSA P-384?",
  "La zone reste valide pendant tout le changement. Leazone signe d'abord avec les deux algorithmes, puis publie les nouvelles clés. Il vous demandera ensuite de remplacer le DS chez votre registrar : vérifiez qu'il accepte l'algorithme 14.":
    "The zone stays valid during the whole change. Leazone first signs with both algorithms, then publishes the new keys. It will then ask you to replace the DS at your registrar: check that it accepts algorithm 14.",
  "Changement d'algorithme lancé.": "Change of algorithm started.",
  "Changement d'algorithme annulé.": "Change of algorithm cancelled.",
  "Annuler le changement d'algorithme ?": "Cancel the change of algorithm?",
  "Les nouvelles clés sont supprimées et la zone garde l'ancien algorithme. Si vous avez déjà donné le nouveau DS à votre registrar, n'annulez pas : la zone deviendrait injoignable pour les résolveurs qui valident.":
    "The new keys are deleted and the zone keeps the old algorithm. If you already gave the new DS to your registrar, do not cancel: the zone would become unreachable for resolvers that validate.",
  "Chez votre registrar, remplacez l'ancien DS par le nouveau (algorithme {n}). Attendez qu'il soit en ligne, puis confirmez.":
    "At your registrar, replace the old DS with the new one (algorithm {n}). Wait until it is online, then confirm.",
  "ancien": "old",
  "Passage de {from} à {to}": "Moving from {from} to {to}",
  "La zone reste valide à chaque étape. Les attentes laissent aux résolveurs le temps d'oublier l'état précédent.":
    "The zone stays valid at each step. The waits give the resolvers time to forget the previous state.",
  "Signature avec les deux algorithmes": "Signing with both algorithms",
  "Publication des nouvelles clés": "Publication of the new keys",
  "Remplacement du DS chez votre registrar": "Replacement of the DS at your registrar",
  "Retrait des anciennes clés": "Removal of the old keys",
  "fin {d}": "ends {d}",
  "Fait": "Done",
  "À faire": "To do",
  "En cours": "In progress",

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
  "ECDSA P-384 (recommandé)": "ECDSA P-384 (recommended)",
  "Le plus sûr des trois. Les réponses sont un peu plus grosses.": "The safest of the three. The answers are a little larger.",
  "Seulement si votre registrar refuse P-384 : à abandonner avant la fin de 2027.": "Only if your registrar refuses P-384: to be dropped before the end of 2027.",
  "Compact, mais à abandonner avant la fin de 2027, et pas compris partout.": "Compact, but to be dropped before the end of 2027, and not understood everywhere.",
  "Preuve d'absence d'un nom": "Proof that a name does not exist",
  "NSEC3 (recommandé)": "NSEC3 (recommended)",
  "Cache la liste des noms de la zone.": "Hides the list of names in the zone.",
  "Plus simple, mais permet de lister tous les noms de la zone.": "Simpler, but lets anyone list all the names in the zone.",
}
