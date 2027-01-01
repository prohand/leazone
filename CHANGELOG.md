# Changements

## 1.14.2

Suite du passage à P-384 : passkeys, sauvegarde SFTP et alerte sur le certificat. La base ne change pas de version. **En HA, mettez à
jour les deux nœuds, puis l'image du témoin.**

### À faire après la mise à jour

- Rien d'obligatoire tout de suite. À faire avant la fin de 2027, si vous êtes concerné :
  - **Certificat importé ou déposé dans `/data/tls`** : si *Paramètres > HTTPS* affiche une alerte, remplacez-le par un certificat avec
    une clé P-384 ou RSA 3072.
  - **Sauvegarde SFTP** : une clé de serveur déjà confirmée est gardée. Pour en changer, retirez les clés P-256 et Ed25519 du serveur
    SFTP s'il en a une autre, puis **Tester** et confirmez la nouvelle empreinte.
  - **Passkeys** : celles qui existent gardent leur clé. Recréez-les si votre appareil connaît P-384.
- Si vous venez d'une version 1.13.1 ou plus ancienne, suivez aussi « À faire après la mise à jour » de la 1.14.0.

### Ce qui change pour vous

- **Paramètres > HTTPS** : une alerte dit quoi faire si la clé du certificat est en P-256 ou Ed25519.
- **README** : dates du NIST pour P-384 et RSA, et ce que Leazone ne décide pas seul.

### Sécurité

- **Passkeys** : P-384 est demandé en premier. P-256 reste accepté, car beaucoup d'appareils ne connaissent que lui.
- **Sauvegarde SFTP** : au premier test, Leazone prend la meilleure clé du serveur (P-384, puis RSA).

## 1.14.1

Mise à jour des bibliothèques de la 1.14.0. La base ne change pas de version. **En HA, mettez à jour les deux nœuds, puis l'image du
témoin.**

### À faire après la mise à jour

- Rien d'obligatoire.
- Si vous venez d'une version 1.13.1 ou plus ancienne, suivez aussi « À faire après la mise à jour » de la 1.14.0.

### Ce qui change pour vous

- L'icône « Utilisateurs » a un nouveau dessin.
- **Construire l'image vous-même** : l'interface est construite avec Node 26. Avec votre propre `NODE_IMAGE`, passez aussi à cette
  version.

### Sécurité

- **DNS** : la bibliothèque DNS est à jour. Elle ajoute une limite à la lecture des messages.

## 1.14.0

Nouvelle interface, passage aux signatures P-384, corrections DNS, DHCP et cluster. La base ne change pas de version. **En HA,
mettez à jour les deux nœuds, puis l'image du témoin.**

### À faire après la mise à jour

- Rien d'obligatoire tout de suite. Le NIST demande d'abandonner P-256 et Ed25519 avant la fin de 2027. Pour passer à P-384 ce
  qui existe déjà :
  - **Cluster** : une fois les deux nœuds **et** le témoin à jour, *Cluster > Changer la clé*, puis mettez la nouvelle clé dans le
    fichier du témoin.
  - **Zones signées (DNSSEC)** : vérifiez que votre registrar accepte l'algorithme 14, puis **Passer à P-384** sur la page de la
    zone. Leazone vous dit quand remplacer le DS.
  - **Certificat importé** : importez-en un avec une clé P-384 ou RSA 3072.
- **Revenir à la 1.13.1 après avoir changé la clé du cluster** demande de ramener les deux nœuds en même temps et de redonner sa
  clé au témoin. Voir « Changer la clé du cluster » dans le README.

### Ce qui change pour vous

- **Nouvelle interface**
  - Police plus lisible : 0 et O, ou 1 et l, ne se confondent plus dans une adresse ou une clé.
  - Menu sombre, thème sombre bleu nuit, icônes dans les titres et devant les appareils.
  - Les filtres et la page Cluster tiennent sur un téléphone. Les textes trop pâles sont plus foncés.
- **Tableau de bord** : plus serré, avec l'écart par rapport aux 24 h d'avant. Nouveaux blocs : derniers baux, dernières requêtes
  bloquées et schéma des deux nœuds. Votre disposition est gardée.
- **Logos des sites** devant les domaines et les services à bloquer. Ils sont dans Leazone : aucune requête ne part vers Internet.
- **DNSSEC** : P-384 est le choix par défaut. Une zone déjà signée peut changer d'algorithme sans coupure.
- **Chiffrement post-quantique** : l'interface montre s'il est utilisé pour votre connexion, le cluster et les redirecteurs chiffrés.
- **API** : `GET /dhcp/leases?sort=recent` donne les derniers baux donnés ou renouvelés.

### Sécurité

- **Cluster** : l'échange de clés post-quantique est obligatoire entre les nœuds et avec le témoin.
- **Certificats** : clé P-384 pour le certificat auto-signé et celui de Let's Encrypt, à leur prochain renouvellement. Le type de clé
  est affiché dans *Paramètres > HTTPS*.
- **DNS** : une réponse n'est plus gardée en cache après la fin de sa signature.

### Corrections

- **DNS**
  - Mises à jour dynamiques : un enregistrement ajouté sur un nom aussi donné par le DHCP peut être retiré ou remplacé. Les
    conditions sur le SOA et les NS sont comparées à ce que le serveur répond, au moment d'écrire.
  - Zones secondaires : une annonce reçue pendant un contrôle en échec est suivie. Après un changement de serveur primaire, la
    première copie est entière, même après un redémarrage.
- **DHCP**
  - L'autre nœud n'est plus signalé comme un serveur DHCP étranger après un refus d'adresse par un appareil.
  - Corriger la réservation d'un appareil connecté lui donne aussitôt son nom. Les noms DNS suivent l'état final du bail.
  - Le test par ping ne bloque plus un appareil réservé qui répond lui-même.
  - Un bail libéré pendant que les nœuds sont coupés reste libéré.
  - Une réservation dans une étendue qui n'enregistre pas les noms ne bloque plus son nom ailleurs.
  - Import de réservations avec des tabulations : une case vide ne décale plus les colonnes.
- **Cluster** : un nœud revenu à une ancienne version puis remis à jour reprend toute la configuration du primaire. Plus de faux
  écart de configuration entre deux versions différentes.
- **Changements faits en même temps** par plusieurs personnes : ils sont tous gardés, ou refusés avec un message clair.
- **Sauvegarde hors du serveur** : un « Envoyer maintenant » en échec est réessayé. L'alerte se ferme quand les sauvegardes
  automatiques sont coupées.
- **Blocage** : une liste dont l'adresse a changé pendant qu'elle était coupée est téléchargée dès son activation.
- **Alertes** : les messages d'un même problème arrivent dans l'ordre. Le nom de l'expéditeur d'un e-mail garde ses accents.
- **Let's Encrypt** : un renouvellement coupé par un arrêt reprend au démarrage.
- **Interface**
  - Journal d'audit : une date incomplète n'affiche plus un écran d'erreur.
  - Redirecteur : une partie de zone inverse (`0/26.2.0.192.in-addr.arpa`) est acceptée.
  - Notifications : le formulaire dit quand un secret est à saisir à nouveau, et le port suit le chiffrement choisi.
  - Modifier un nœud du cluster garde le préfixe de l'IP virtuelle.
  - Étendue : « Autre numéro… » laissé vide est signalé, au lieu d'enlever le VLAN.

## 1.13.1

Corrections de la 1.13.0. La base ne change pas de version. **En HA, mettez à jour les deux nœuds, puis l'image du témoin.**

### À faire après la mise à jour

- Rien d'obligatoire.
- **Zones importées de Technitium avec la 1.13.0** : si une étendue avait été refusée pendant l'import, les noms de ses appareils
  manquent dans la zone. Ajoutez-les à la main, ou supprimez la zone puis refaites l'import (les changements faits depuis dans
  cette zone sont perdus).

### Ce qui change pour vous

- **Prometheus** : nouvelle métrique `leazone_dns_cache_prefetched_total`, le nombre de réponses du cache renouvelées avant leur
  expiration.

### Sécurité

- **Refus des adresses privées données par Internet** : il s'applique aussi aux adresses écrites avec votre propre préfixe DNS64.
- **Zones secondaires** : la limite de temps d'une copie par différences est respectée dans tous les cas.
- **Mises à jour DNS signées** : un DNAME ne peut plus masquer les enregistrements d'une vue, comme dans l'interface.

### Corrections

- **DNS64**
  - Un nom reste joignable quand son serveur répond par une erreur à la demande d'adresse IPv6.
  - Une panne passagère n'est plus prise pour « ce nom n'a pas d'adresse ».
  - Les autres serveurs DNS qui interrogent vos zones reçoivent la vraie réponse. Avant, une zone signée pouvait être refusée.
- **Cache** : un renouvellement en avance qui échoue ne fait plus servir une réponse périmée quand le redirecteur est revenu.
- **Copies de zones (IXFR)**
  - Deux serveurs secondaires derrière la même adresse ne peuvent plus recevoir des différences calculées pour l'autre.
  - Après un changement de serveur primaire, la première copie est toujours entière, même après un redémarrage.
- **Audit** : une entrée écrite avant la mise à l'heure de l'horloge ne provoque plus de fausse alerte « chaîne interrompue ».
- **Cluster** : réappliquer un changement perdu est refusé, avec un message clair, s'il laisse le serveur sans certificat, supprime
  une clé TSIG ou un VLAN encore utilisé, ou dépasse 100 expressions régulières. Annuler une suppression suit la même limite.
- **Import Technitium** : les noms des appareils d'une étendue refusée sont gardés dans la zone.
- **Interface** : l'historique nomme les champs des nouveaux types d'enregistrements. Un texte anglais des clés TSIG est corrigé.

## 1.13.0

Nouveautés DNS, corrections du cluster et de l'import Technitium. La base ne change pas de version. **En HA, mettez à jour les
deux nœuds, puis l'image du témoin.**

### À faire après la mise à jour

- Rien d'obligatoire.
- **En HA**, attendez que les deux nœuds soient à jour avant d'utiliser les nouveaux types d'enregistrements, les expressions
  régulières, DNS64 ou « Le plus rapide d'abord » : l'ancienne version les ignore.
- **Déjà passé de Technitium à Leazone ?** Si le nom d'un appareil reste sur une ancienne adresse, supprimez son enregistrement
  manuel (A et PTR) : le DHCP reprend le nom au prochain renouvellement du bail.

### Ce qui change pour vous

- **Nouveaux types d'enregistrements** : TLSA, SSHFP, NAPTR, URI et DNAME, aussi à l'import d'une zone ou de Technitium.
- **Cache plus rapide** : un nom encore demandé à la fin de sa durée de vie est renouvelé en arrière-plan. Activé par défaut,
  réglable dans *Paramètres > DNS*.
- **Redirecteurs** : au choix, l'ordre de la liste (comme avant) ou le plus rapide d'abord.
- **DNS64** (désactivé par défaut) : pour un réseau d'appareils en IPv6 seul derrière une passerelle NAT64.
- **Listes noire et blanche** : une règle entre deux `/` est une expression régulière. Ex. : `/^ads?[0-9]*\./`.
- **Journaux** : bouton *Exporter CSV* pour les requêtes DNS et le DHCP, avec les filtres en cours (50 000 lignes au plus).
- **Copies de zones** : Leazone envoie et demande les seules différences (IXFR) quand c'est possible, sinon la zone entière.

### Corrections

- **Cluster**
  - Réappliquer un changement perdu suit les mêmes règles qu'un changement normal : pas de doublon, pas d'étendues qui se
    chevauchent, et un message clair quand un nom est déjà pris.
  - Réappliquer un enregistrement augmente le numéro de série de sa zone : les serveurs qui la copient le voient.
  - Réappliquer un certificat HTTPS remplace celui en service. Avant, l'ancien pouvait rester servi.
  - Un nœud ou un témoin démarré avec une mauvaise heure est accepté dès que son horloge est juste, sans redémarrage.
- **Sauvegarde** : restaurer un fichier d'une ancienne version remet à leur valeur de départ les réglages qu'il ne connaît pas, sauf
  ceux qui limitent un accès. Avant, un enregistrement pouvait rester limité à une vue supprimée, et n'être donné à personne.
- **Import Technitium**
  - Les noms écrits par le DHCP de Technitium ne deviennent plus des enregistrements manuels, que les baux ne pouvaient pas changer.
  - Les zones DNS d'une étendue importée sont créées si besoin.
  - La passerelle et les serveurs situés dans la plage deviennent des exclusions, comme le fait Technitium sans le dire.
  - Les serveurs WINS et CAPWAP sont importés. Tous les réglages non repris sont nommés.
- **DHCP**
  - IPv6 : annuler la suppression d'une étendue rend leurs baux et leurs noms aux appareils. Avant, leurs adresses pouvaient être
    données à d'autres.
  - Un appareil qui demande une adresse pendant que le nœud prend l'IP virtuelle reçoit sa réponse du premier coup.
  - Répartition entre les deux nœuds : un appareil à adresse fixe qui demande seulement ses options (INFORM) à un nœud reçoit une
    réponse.
  - Un réseau (`10.0.0.0/8`) n'est plus accepté à la place d'un nom de domaine.
- **Audit** : plus de fausse alarme de chaîne interrompue après un démarrage avec une horloge en retard.
- **Vues DNS** : un nom de 50 caractères est accepté, accents compris.
- **Journal DHCP** : les étendues IPv6 sont dans le filtre, et le nom d'une étendue IPv6 ouvre bien ses baux.

## 1.12.0

Interface plus lisible et corrections. La base ne change pas de version. **En HA, mettez à jour les deux nœuds, puis l'image du témoin.**

### À faire après la mise à jour

- Rien d'obligatoire.
- **Passkeys et SSO avec une adresse à accents** (`https://réseau.exemple.fr`) : si la connexion ne marchait pas, enregistrez de
  nouveau l'adresse publique dans *Paramètres > Général*.

### Ce qui change pour vous

- **Tableau de bord** : une ligne en haut dit si tout fonctionne (DNS, redirecteurs, DHCP, cluster, certificat) et mène à la page
  concernée. Les chiffres clés ont une petite courbe de la dernière heure. « Bien démarrer » disparaît quand il ne reste que le
  certificat à importer.
- **Couleurs** : boutons et menu actif en bleu, fond légèrement teinté, thème sombre bleuté.
- **Menu** : plus serré sur un écran bas, *Paramètres* reste visible.
- **Baux et appareils** : barre du temps restant (orange quand l'appareil n'a pas renouvelé à temps) et état plus visible.
- **Zones** : une couleur par type d'enregistrement.
- **Téléphone** : les filtres des baux, des appareils et des journaux sont derrière un bouton, qui dit combien sont actifs.
- **Export d'une zone** : les noms créés par le DHCP n'y sont plus. Réimportés, ils devenaient des enregistrements manuels que le
  DHCP ne mettait plus à jour.
- **Historique et audit** : les libellés qui manquaient sont là (DNS chiffré, adresses privées, DS publié).

### Corrections

- **DNS**
  - Zone signée ici et déclarée chez le parent : la question DS est posée au parent. Un résolveur qui valide derrière Leazone
    pouvait refuser toute la zone.
  - Un enregistrement manuel peut être créé, importé ou ajouté par une mise à jour dynamique sur un nom déjà donné par le DHCP : il
    passe avant.
  - Listes de blocage : un commentaire `##` après un domaine ne fait plus ignorer la ligne.
  - *Paramètres > DNS* par l'API : DoT et DoH ne sont plus coupés quand la demande ne les cite pas.
- **DHCP**
  - Avec une IP virtuelle, un renouvellement envoyé directement à l'adresse du nœud reçoit bien sa réponse.
  - DHCPv6 derrière un relais : la réponse part vers le port 547, comme le veut la norme.
  - Journal DHCP : un message sans effet n'est plus noté comme réussi, et une attribution rapide DHCPv6 est notée comme une
    attribution.
  - Un appareil au bail très long n'est plus retiré de la liste des appareils tant que son bail est actif.
- **Cluster**
  - Réappliquer un changement perdu ne fait plus reculer le numéro de série de la zone et ne retire plus sa signature.
  - Réappliquer une zone supprimée avec ses enregistrements marche. Si l'élément parent n'existe plus, le message le dit.
  - Un changement de clé fini par l'autre nœud est écrit dans l'audit.
  - Sur un secondaire en bonne santé, la page Cluster ne montre plus le témoin comme en panne.
- **Audit** : le remplacement d'un secret ou d'une adresse d'alerte est noté, même si rien d'autre ne change.
- **Interface**
  - *Statistiques* : plus de trait rouge « erreurs » quand il n'y en a aucune, et les valeurs de l'axe ne sont plus coupées.
  - Fiche d'un client : un journal qui ne se charge pas affiche l'erreur, et non « aucune requête ».
  - Restauration refusée : l'erreur est visible, la fenêtre de confirmation se ferme.
  - *Utilisateurs* et *Sauvegarde* : les accès ouverts et les destinations se mettent à jour sans recharger la page.
  - Les noms et commentaires avec des accents ont la longueur annoncée.
  - En anglais, il ne reste plus d'erreur en français sur la vérification des mises à jour et les statistiques.

## 1.11.0

La clé du cluster se change depuis l'interface. La base ne change pas de version. **En HA, mettez à jour les deux nœuds, puis l'image
du témoin.**

### À faire après la mise à jour

- Rien d'obligatoire. Pour changer la clé, le témoin doit lui aussi être en 1.11.0.

### Ce qui change pour vous

- **Clé du cluster** : *Cluster > Clé du cluster > Changer la clé* crée une nouvelle clé et l'envoie à l'autre nœud et au témoin,
  sans couper le DNS, le DHCP ni le rôle de primaire. L'ancienne clé et l'ancien code d'adhésion ne marchent plus à la fin.
- Si un nœud ou le témoin est perdu, le changement peut se faire sans lui. Il devra ensuite recevoir la nouvelle clé (README,
  « Changer la clé du cluster »).
- Après un changement, la page Cluster rappelle de mettre la nouvelle clé dans le fichier du témoin.
- **Audit** : le changement de clé, sa fin et son annulation y sont écrits.

## 1.10.0

Version de sécurité et d'améliorations. **En HA, mettez à jour les deux nœuds, puis l'image du témoin.**

### À faire après la mise à jour

- La base passe à la version 21. Un retour à une version plus ancienne révoque les jetons d'API limités à des adresses, à des noms
  ou à des types.
- Vérifiez le pare-feu : le port **TCP 7443** ne doit être ouvert qu'entre les nœuds et le témoin.
- *Paramètres > Général* : si *Reverse proxies de confiance* contient tout un réseau, remplacez-le par l'adresse du proxy (la page
  vous le signale).
- Facultatif : activez *Paramètres > DNS > Refuser les adresses privées données par Internet*.

### Ce qui change pour vous

- **Mots de passe** : un mot courant, une suite de touches ou une répétition est refusé. Ceux déjà en place continuent de marcher.
- **DNS chiffré** : Leazone peut répondre en DoT (port 853) et en DoH (`/dns-query`) aux réseaux autorisés. Désactivé au départ
  (*Paramètres > DNS*), avec le certificat de l'interface.
- **DNS** : nouveau réglage, désactivé au départ, qui retire les adresses privées des réponses venues d'Internet, avec des exceptions.
- **Alertes** : connexion bloquée après trop d'échecs, nouvel administrateur, jeton d'API bientôt expiré, journal d'audit presque plein,
  autre serveur DHCP sur le réseau.
- **Jetons d'API** : ils peuvent être limités à des adresses IP et, pour les zones choisies, à certains noms et types
  d'enregistrements. Créez-les une fois les deux nœuds à jour : une version plus ancienne les refuse.
- **Accès ouverts** : *Utilisateurs* montre aux administrateurs les jetons et les sessions de tous les comptes, avec un bouton pour les
  retirer. *Mon compte > Sessions* : bouton *Fermer toutes mes autres sessions*.
- **Copies de sauvegarde** : une fois par semaine, la dernière copie de chaque destination est relue et essayée. Une alerte part si
  elle ne peut pas être restaurée.
- **Journal d'audit** : filtres par date, résultat et nœud.
- **API** : recherche et pages (`q`, `limit`, `offset`) pour les enregistrements, les baux et les réservations.
- **DHCP** : une même machine ne prend pas plus de la moitié des adresses d'une étendue sous d'autres adresses MAC (16 sont toujours
  permises, les réservations ne comptent pas). Un appareil qui change d'adresse garde l'ancienne quelques secondes, le temps de
  vérifier qu'elle est libre.
- **Page de connexion** : le numéro de version n'est affiché qu'une fois connecté.
- **Audit** : enregistrer sans rien changer n'ajoute plus de ligne. Un compte fait au plus 50 000 modifications par jour.

### Sécurité

- **DHCP (IPv4 et IPv6)** : le bail et le nom DNS d'un appareil sont mieux protégés contre les demandes faites en son nom.
- **Cluster et témoin** : le port 7443 a des limites de connexions, avec des places gardées pour les nœuds connus. Les nœuds ne
  suivent plus de redirection.
- **Interface web** : les connexions qui n'envoient rien laissent leur place aux autres, et les grandes listes sont préparées
  quelques-unes à la fois.
- **SSO** : une identité refusée le reste, même quand un changement perdu est repris après une bascule.
- **Listes de blocage** : la partie de l'adresse qui peut contenir une clé n'est montrée qu'aux administrateurs, et n'est plus écrite
  dans l'audit ni dans les journaux.
- **Journaux du conteneur** : les messages causés par des demandes DHCP sont limités.

### Corrections

- `X-Forwarded-For` accepte une adresse suivie d'un port, comme l'écrivent certains proxies.

## 1.9.5

Version de corrections. La base ne change pas de version. **En HA, mettez à jour les deux nœuds, puis l'image du témoin.**

### À faire après la mise à jour

- **TXT à plusieurs chaînes** (imprimantes AirPrint, DNS-SD) déjà importés : les versions d'avant les avaient collées en une seule.
  Importez-les de nouveau, ou modifiez-les avec *Plusieurs chaînes séparées*.
- En HA, évitez de modifier un TXT à plusieurs chaînes sur un nœud encore en 1.9.4 : il les réunirait.

### Ce qui change pour vous

- **IP virtuelle** : `ip addr` l'affiche maintenant avec une durée de vie de quelques secondes, prolongée sans arrêt. C'est normal.
- **Copies de zones** : un NOTIFY au plus toutes les 5 secondes par zone ; les changements rapprochés sont annoncés ensemble.
- **API** : une valeur du mauvais type (texte à la place d'un nombre, nombre trop grand) répond 422 avec le nom du champ, au lieu de
  400. Un NS sur `*` et une adresse AAAA avec un nom d'interface (`fe80::1%eth0`) sont refusés.
- **DHCP en HA** : une adresse libérée pendant que les nœuds sont coupés l'un de l'autre reste réservée à son appareil jusqu'à ce que
  l'autre nœud le sache, ou jusqu'à la fin prévue du bail. Gardez les deux nœuds à l'heure (NTP), à moins de 10 secondes d'écart.
- **Interface** : le formulaire d'un redirecteur DoH montre son port et son nom TLS.

### Corrections

- **DHCP**
  - En HA, un appareil avec réservation ne perd plus son bail quand les deux nœuds lui répondent (après une coupure de courant, par
    exemple) : son renouvellement était refusé.
  - En HA, quand les deux nœuds donnent des durées différentes au même appareil, ils gardent tous les deux la plus longue.
  - Une adresse libérée pendant une coupure entre les nœuds n'est plus redonnée trop tôt, et un nœud isolé ne refuse plus un bail
    qu'il ne connaît pas.
  - Un paquet DHCP sans option de fin est accepté.
- **Noms DNS des baux**
  - Deux appareils du même nom : les deux nœuds donnent la même réponse, même après une coupure.
  - Un appareil revenu sur son ancien VLAN a la même adresse DNS sur les deux nœuds.
  - Un bail pris pendant que sa zone était supprimée reçoit son nom dès qu'elle revient.
- **Cluster**
  - Si Leazone s'arrête brutalement ou se bloque sur le primaire, l'hôte retire l'IP virtuelle tout seul : elle ne reste plus sur deux
    machines à la fois.
  - Avec un témoin par ping, un ordre de rebascule reçu en retard, après une coupure, est refusé, et les deux nœuds ne prennent plus le
    rôle en même temps après deux pannes croisées.
- **DNS**
  - Un redirecteur DoH reprend en 6 secondes environ quand sa connexion est coupée sans prévenir, au lieu de 15 minutes.
  - Un serveur secondaire qui copie beaucoup de zones, ou une zone qui change souvent, se met à jour en quelques secondes.
  - Un TXT garde ses chaînes séparées partout : interface, API, import, export, mises à jour et copies.
  - Les délégations imbriquées, les noms sous un DNAME et les zones signées avec une délégation répondent comme BIND.
  - Zone secondaire : un nom sous `*` ne fait plus répondre « n'existe pas » à la place d'une réponse vide.
- **Interface**
  - Leazone demande avant de perdre une saisie non enregistrée, dans tous les formulaires.
  - Au clavier, fermer une fenêtre ramène au bouton qui l'a ouverte.
  - Désactiver une interface qui n'est plus sur le serveur n'affiche plus d'erreur.
  - Enregistrer sans rien changer garde le nom TLS d'un redirecteur DoH, les espaces d'une option DHCP et la liste des relais.

## 1.9.4

Version de corrections. La base ne change pas de version. **En HA, mettez à jour les deux nœuds, puis l'image du témoin.**

### À faire après la mise à jour

- Rien.

### Corrections

- **DNS** : en mode récursif, charger beaucoup de zones d'un coup (import, démarrage du cluster) ne ralentit plus les réponses.
- **Cluster**
  - Une sauvegarde restaurée pendant une synchronisation ne peut plus envoyer à l'autre nœud des données avec la mauvaise clé.
  - Avec un témoin par ping, un primaire dont la base de données est bloquée rend son rôle plus tôt, bien avant que l'autre nœud le
    prenne. Le nœud préféré attend deux battements de plus (2 secondes par défaut) avant de remplacer un nœud qui ne répond plus.
  - Après une coupure du réseau, un ancien message arrivé en retard ne remplace plus l'état récent de l'autre nœud : un nœud pouvait
    prendre le rôle trop tôt.
  - Avec un témoin par ping, un primaire qui a rendu son rôle parce qu'il était trop lent écoute l'autre nœud avant de le reprendre.
  - Avec un témoin par ping, un nœud coupé du réseau juste après avoir pris le rôle se met bien de côté.
  - Quand un appareil change de VLAN, les deux nœuds donnent son nom à la même adresse, même si un seul peut vérifier l'ancienne.
- **Import depuis Technitium** : un redirecteur sur `*.domaine` est importé pour `domaine`, au lieu d'être refusé. Si `domaine` a déjà
  son propre redirecteur, l'import le dit et garde celui-là.

## 1.9.3

Version technique : Leazone fonctionne exactement comme en 1.9.2. **Depuis la 1.9.2, la mise à jour n'est pas nécessaire.**

### À faire après la mise à jour

- Rien.

### Corrections

- Un test du cluster pouvait échouer par hasard et bloquer la publication d'une version.

## 1.9.2

Version de corrections : les petits défauts connus de la 1.9.1, et ceux trouvés par une deuxième relecture du cluster. La base ne
change pas de version. **En HA, mettez à jour les deux nœuds, puis l'image du témoin.**

### À faire après la mise à jour

- Rien d'obligatoire.
- **Aucun des deux nœuds ne devient primaire depuis une coupure de courant** : effacez la mémoire du témoin (README, « Clé du
  témoin »). Avec cette version, cela n'arrive plus.

### Ce qui change pour vous

- **Cluster**
  - Un primaire figé (disque ou base de données qui ne répond plus, machine en pause) rend son rôle et l'IP virtuelle.
  - Le nœud préféré ne reprend son rôle que s'il joint le témoin.
  - La page *Cluster* dit qu'un témoin en erreur répond, au lieu de le donner injoignable.
- **DNS**
  - Zones inverses : les noms avec « / » sont acceptés, pour une partie de réseau /24 (RFC 2317).
  - Un enregistrement TXT peut être vide.
- **Interface en anglais** : les messages d'erreur et les états envoyés par le serveur sont traduits.

### Sécurité

- « Passkey seulement » est refusé si aucune passkey d'administrateur ne marche à l'adresse actuelle de l'interface.

### Corrections

- **Cluster**
  - Après une coupure de courant sur les deux nœuds, l'un d'eux redevient toujours primaire.
  - Allonger le bail du témoin ne prolonge plus celui déjà accordé.
  - Une rebascule n'est plus annulée par une décision prise au même moment.
  - Des modifications faites ensemble arrivent ensemble sur l'autre nœud, quel que soit leur nombre.
  - Une IP virtuelle que le système a refusé de retirer est retirée au tour suivant.
- **DNS**
  - Mode récursif : un serveur ancien, qui refuse EDNS, est interrogé de nouveau sans. Un alias public vers un sous-domaine
    qu'une zone locale délègue à des serveurs publics a de nouveau une réponse.
  - Un alias vers un sous-domaine délégué donne aussi les serveurs de ce sous-domaine.
  - DNSSEC : la question NSEC sur un alias n'est plus refusée. Une nouvelle clé qui ne peut pas signer (cas très rare) n'est plus
    donnée à une zone.
  - L'avertissement « redirecteur non utilisé » s'affiche aussi quand vous tapez un réseau comme nom de zone.
- **Sauvegardes** : une copie hors du serveur datée du futur ne fait plus effacer les vraies.
- **Journaux** : une entrée d'audit datée du futur ne bloque plus le nettoyage de l'audit.
- **Connexion** : une demande de passkey expirée ne compte plus comme un échec.

## 1.9.1

Version de corrections : 45 points trouvés par une relecture de tout le code. La base ne change pas de version.
**En HA, mettez à jour les deux nœuds, puis l'image du témoin.**

### À faire après la mise à jour

- **Réservations DHCP** : une réservation sur une adresse de Leazone (un des nœuds ou l'IP virtuelle) n'est plus donnée. Changez
  son adresse. Le journal du serveur affiche un avertissement quand l'appareil la demande.
- **Témoin par ping** : donnez plusieurs IP qui répondent toujours. Un primaire qui ne voit plus ni l'autre nœud ni aucune
  de ces IP rend maintenant son rôle et l'IP virtuelle.
- **Redirecteur DoH dont l'URL contient une IP** : si vous aviez changé cette IP, ouvrez le redirecteur et enregistrez-le, pour
  qu'il utilise la nouvelle.
- **Étendues importées de Technitium** : vérifiez leurs serveurs DNS. L'import pouvait garder l'adresse de l'ancien serveur.

### Ce qui change pour vous

- **DNS**
  - Une zone sans enregistrement NS donne le *Serveur principal* de son SOA. Les autres serveurs acceptent alors de la copier.
  - Mode récursif : un alias public qui mène à une zone locale ou au domaine d'un redirecteur conditionnel y est suivi.
  - Les TTL minimum et maximum s'appliquent dès la première réponse.
  - L'interface avertit quand un redirecteur conditionnel n'est pas utilisé, parce qu'une zone locale répond à sa place.
- **DHCP**
  - Le nom d'un appareil qui change de VLAN le suit, si son ancienne adresse ne répond plus. Derrière un relais et en IPv6, il
    reste à l'ancien bail jusqu'à sa fin.
  - Import CSV des réservations : une colonne absente du fichier laisse la valeur enregistrée, une case vide l'efface.
  - Un domaine DNS laissé vide suit le domaine de l'étendue.
- **Connexion**
  - Le nombre d'échecs retenu pour une adresse IP baisse avec le temps : quelques fautes de frappe par jour derrière une
    adresse partagée ne la bloquent plus.
  - Sur un autre port que celui de l'adresse publique, la page dit pourquoi les passkeys ne marchent pas.
- **Cluster**
  - Témoin par ping : si les deux nœuds se voient, un primaire est élu même quand les IP à pinguer ne répondent pas.
  - `leazone cluster witness-key` marche aussi pour un cluster créé dans l'interface.
- **Import Technitium** : chaque enregistrement non repris est listé avec la raison.

### Sécurité

- « Passkey seulement » et la liste des proxies de confiance sont refusés s'ils vous enferment dehors.
- Clés TSIG : une clé limitée à une zone supprimée reste modifiable, et la zone supprimée ne donne aucun droit.
- Mode récursif : un nom privé n'est plus demandé à Internet quand un alias public y mène.
- Témoin : après un disque plein, il refuse toujours un nœud en retard, tant qu'il n'est pas redémarré.

### Corrections

- **Cluster**
  - Un témoin qui ne peut plus écrire (disque plein) ne fait plus perdre son rôle au primaire. La page *Cluster* et l'alerte
    donnent la raison.
  - Le retour automatique au primaire d'origine a lieu même si la configuration change souvent.
  - Un témoin réinstallé avec la clé d'un nouveau cluster repart de zéro.
  - Toutes les formes d'adresse IPv6 du témoin sont acceptées dans le formulaire.
- **DNS**
  - DNSSEC : des réponses correctes ne sont plus refusées (zones en opt-out, alias placé après sa cible, nom `*`, type RRSIG).
  - Un redirecteur ancien, sans EDNS, est utilisé au lieu de donner une erreur.
  - Zones secondaires : les noms avec un point dans une étiquette ont une réponse.
  - Une réponse trop grande donne une erreur tout de suite, au lieu de faire attendre le client.
  - Un MX vide (`0 .`) est accepté.
  - Blocage : une liste dont vous corrigez l'adresse est téléchargée tout de suite.
- **DHCP**
  - Une zone supprimée puis recréée, rétablie ou restaurée retrouve les noms des baux en cours.
  - Le port du switch et le relais restent affichés après un renouvellement.
  - Une adresse réservée trouvée occupée est mise de côté 5 minutes, au lieu d'une heure.
  - La fiche d'un client ouverte par son adresse IP montre le bon appareil.
  - Un export de réservations importé de nouveau ne change rien.
  - Une étendue dont la suppression échoue garde ses noms DNS.
- **Sauvegardes**
  - Une restauration réussit même si un compte avec double authentification a été créé depuis.
  - Après une restauration, les serveurs secondaires prennent bien le contenu restauré.
  - Un disque plein ou un arrêt ne laisse plus de fichier incomplet. Une sauvegarde datée du futur ne bloque plus les envois.
- **Journaux, statistiques et alertes**
  - *Vider les journaux* efface aussi les dernières entrées, pas encore écrites.
  - Les jours sont exacts autour du changement d'heure.
  - Un type DNS sans nom est noté `TYPEnnn`.
  - Le dernier message de bascule donne toujours le rôle réel du nœud.
  - Un message trop long pour Discord ou ntfy est coupé, au lieu d'être refusé.
  - Alerte « Nouvel appareil » : seuls les messages envoyés comptent dans la limite.
- **Let's Encrypt** : une demande de plusieurs noms chez un fournisseur lent peut aller au bout.
- **Interface** : une erreur de chargement (journal DNS en direct, carte DHCPv6) est affichée.

## 1.9.0

Suite de la version de sécurité 1.8.0 : elle termine les corrections que celle-ci ne faisait qu'en partie. La base change de
version (migrations 0018 à 0020), sans rien à faire. **En HA, mettez à jour les deux nœuds** : entre deux versions différentes, la
configuration ne se copie plus et une partie des corrections ne s'applique pas.

### À faire après la mise à jour

- **Relais DHCP** : regardez *Journaux > DHCP*. Un relais noté *ignoré* envoie depuis une adresse que Leazone ne peut pas
  vérifier. Ajoutez l'adresse indiquée (*agents relais supplémentaires* en IPv4, *Relais autorisés* en IPv6).
- **Listes de blocage hébergées chez vous** : un nom public qui mène à une adresse interne est refusé. Utilisez l'adresse
  IP, un nom local (`.lan`, `.home.arpa`…) ou un nom d'une zone de Leazone.
- **Règles de blocage par VLAN** : vérifiez celles des clients qui passent par un routeur. Ils suivent maintenant
  l'interface par laquelle le serveur leur répond. Une règle par réseau client est plus sûre.
- **Témoin en conteneur** : mettez à jour les deux nœuds, puis l'image du témoin, et **seulement après** refaites ses commandes
  avec la nouvelle clé (page *Cluster*, « Code d'adhésion et clé du témoin »). Un témoin en 1.8.0 refuse la nouvelle clé.
  Sans cela il continue de marcher, et la page *Cluster* l'affiche « non protégé ».
- **Sauvegardes** : si ce n'est pas déjà fait depuis la 1.8.0, refaites-en une avec un nouveau mot de passe, puis supprimez
  les copies de la 1.7.1 et d'avant.

### Ce qui change pour vous

- **DHCP**
  - Libérer ou refuser une adresse prend environ 2 secondes : Leazone vérifie que l'appareil n'y répond plus.
  - Un client derrière un relais change de nom en redemandant son adresse, pas en la renouvelant.
- **DNS**
  - Outil de recherche : 4 recherches à la fois par utilisateur, jetons compris.
  - Mode récursif : un nom sans domaine (`nas`) n'est plus demandé sur Internet, il « n'existe pas » s'il n'est dans aucune
    zone locale.
  - En HA, une mise à jour dynamique signée attend que l'autre nœud ait noté sa signature (1 seconde au plus).
- **Journaux**
  - Au-delà de 100 requêtes par seconde pour un client (3000 d'un coup), le surplus reçoit sa réponse mais n'est pas
    journalisé.
  - Disque presque plein : les journaux se mettent en pause pour garder la place des baux et de la configuration.
  - Le nom d'un appareil IPv6 n'est affiché que si le réseau local le confirme.
- **Alertes**
  - Un envoi en échec est refait pendant plusieurs heures. L'état de chaque canal est affiché dans la page.
  - Nouvelle alerte « Disque presque plein », activée d'office.
  - L'adresse d'un webhook et le sujet ntfy ne sont plus réaffichés en entier, même pour un administrateur.
- **SSO** : une identité dont le nom a été refusé ne peut pas en essayer un autre. Débloquez-la avec **Autoriser**
  (*Paramètres > Connexion unique*).
- **Vérifier une image** : la commande `cosign` du README n'accepte plus que les images publiées depuis `main`.
- **Sauvegardes**
  - Un fichier de Leazone 1.7.1 ou avant n'est restauré que si vous l'acceptez (case à cocher ou `--accept-old-format`).
  - Restaurer sur une autre installation révoque les jetons d'API de la sauvegarde. Créez-en de nouveaux pour vos scripts, ou
    gardez-les (case à cocher ou `--keep-tokens`).
- **Cluster** : un changement perdu n'est réappliqué que si les deux nœuds ont la même version.

### Sécurité

- DNS : la casse des lettres des noms envoyés est tirée au hasard et vérifiée au retour, ce qui rend une fausse réponse bien
  plus difficile. Chaque serveur d'Internet ne reçoit que la partie du nom dont il a besoin.
- DNS : une mise à jour signée ne sert qu'une fois, même après un redémarrage ou une bascule.
- DHCP : l'origine des requêtes relayées, des libérations et des refus d'adresse est vérifiée, aussi avec la MAC de la trame.
- Statistiques : les calculs lourds sont limités et partagés entre les utilisateurs.
- Publication : seule une version lancée depuis `main` est signée.
- Cluster : un compte réinitialisé ferme aussi les sessions ouvertes sur un nœud coupé, dès que le lien revient, même si les
  horloges ne sont pas à la même heure.
- Cluster : le témoin installé avec la nouvelle clé ne répond qu'aux nœuds.

### Corrections

- Résumé d'une restauration : toutes les lignes ont un nom lisible.

## 1.8.0

Version de sécurité : elle corrige les failles trouvées par une analyse de tout le code. La base change de version
(migration 0017). **En HA, mettez à jour les deux nœuds** : entre deux versions différentes, une partie des corrections du
cluster et du DHCPv6 ne s'applique pas.

### À faire après la mise à jour

- **Refaites une sauvegarde, puis supprimez les anciennes** : comptes, empreintes de mots de passe, zones et réservations y
  sont lisibles sans le mot de passe. Les nouvelles sont entièrement chiffrées.
- **SSO avec double authentification** : gardez une passkey ou un TOTP Leazone sur un compte admin, pour entrer si le
  fournisseur est en panne.
- **Relais DHCP** : donnez leurs adresses (*agents relais supplémentaires* en IPv4, *Relais autorisés* en IPv6). Sans
  liste, certains faux relais sont encore acceptés.
- **Témoin** : relancez sa commande d'installation (page *Cluster*), pour que sa clé ne soit plus lisible par tous les
  comptes de la machine.

### Ce qui change pour vous

- **Comptes**
  - Le mot de passe seul ne suffit plus si le compte est lié à un SSO qui fait la double authentification, tant qu'il n'a
    ni passkey ni TOTP dans Leazone.
  - Compte désactivé : ses jetons d'API sont révoqués. SSO coupé, fournisseur changé ou compte dissocié : les jetons créés
    depuis une session SSO aussi.
  - Réinitialiser la MFA ou le mot de passe d'un compte le dissocie du SSO, sauf s'il n'avait pas de mot de passe.
  - 50 jetons d'API actifs par compte. Trop de modifications à la suite sont refusées un court moment.
- **Sauvegardes**
  - Une nouvelle sauvegarde ne peut pas être restaurée par une version plus ancienne. Les anciennes se restaurent toujours.
  - Restaurer sur la même installation garde les passkeys, TOTP, codes de secours, réglages *Sécurité*, *SSO* et
    *Général*, destinations de sauvegarde, droits des clés TSIG et de copie des zones d'aujourd'hui. Ce qui diffère est listé.
  - Restaurer sur une installation neuve : les jetons d'API de la sauvegarde marchent à nouveau et sont listés.
- **DNS**
  - Mode récursif : un domaine public dont le serveur de noms a une adresse privée n'est plus résolu. Ajoutez un
    redirecteur conditionnel. Les noms privés (`.local`, `.internal`, inverses privés…) ne sortent plus vers Internet.
  - Requête sans demande de récursion (`dig +norecurse`) : refusée pour les noms hors des zones locales.
  - Mise à jour dynamique signée avant un redémarrage ou une bascule : refusée. Une clé limitée à des noms ne peut ajouter
    un NS que si ce type est coché.
  - 500 enregistrements par nom et 100 000 par zone au plus.
- **DHCP**
  - Un relais DHCPv6 qui n'est pas un routeur, ou qui a une adresse publique hors des étendues, doit être listé. Un relais
    refusé apparaît dans *Journaux > DHCP*, avec l'adresse à ajouter.
  - DHCPv6 : le nom d'une réservation va seulement à l'appareil réservé. Si son DUID contient la MAC d'une autre de ses
    cartes, réservez-le par son DUID.
  - **Zone avec un `*` manuel** : un appareil sans réservation n'y est plus enregistré, car son nom passerait devant le `*`.
    Donnez aux clients DHCP leur propre sous-domaine, ou réservez les appareils à nommer. Un nom déjà donné reste jusqu'à la
    fin du bail. Même refus pour un nom qui n'existe que dans une vue.
  - DHCPv6 : l'adresse MAC d'un client est lue dans la trame reçue, ce qui demande `NET_RAW` (déjà dans les fichiers compose).
    Sans ce droit, une réservation par MAC peut ne pas être reconnue.
  - Convertir un bail en réservation peut laisser le nom vide, si le DNS avait refusé ce nom au client.
  - 5000 réservations par étendue au plus.
- **Cluster** : un changement perdu qui donne un accès (jeton, passkey, clé TSIG, réglage de sécurité…) n'est plus réappliqué.
  Refaites-le à la main s'il est toujours voulu.
- **Blocage et alertes**
  - Une liste a 5 millions de domaines au plus, 12 millions pour toutes. Au-delà, elle n'est pas appliquée et l'erreur est
    affichée.
  - Règle par VLAN ou par interface : elle suit le réseau du client, pas l'adresse de Leazone qu'il interroge.
  - Au plus 10 alertes de nouvel appareil par heure, les suivantes sont regroupées.
- **Import Technitium** : seul ce que montrait l'aperçu est créé.

### Sécurité : comptes et interface

- Les échecs de connexion comptent même si le client coupe avant la réponse. Une adresse déjà connectée n'est plus bloquée par
  les échecs des autres.
- Session fermée ou réseau retiré des réseaux autorisés : le tableau de bord en direct s'arrête aussi.
- Une session fermée pendant l'ajout d'une passkey, d'un TOTP ou d'un jeton ne laisse plus cet accès derrière elle.
- Connexions limitées en nombre et en durée. Le journal d'audit ne peut plus remplir le disque ni la mémoire.
- L'adresse d'un webhook, ou d'un serveur DoH qui contient un identifiant, est masquée aux comptes qui ne gèrent pas la
  configuration et dans l'audit.

### Sécurité : DNS

- Validation DNSSEC : preuves d'absence plus strictes, temps et calculs limités.
- Résolution récursive : nombre de requêtes limité, aucune vers votre réseau local.
- Un client ne peut plus prendre toutes les places, ni en TCP ni avec beaucoup d'adresses IPv6.
- Import de zone, mises à jour dynamiques, recherches dans les journaux et statistiques : temps et mémoire limités.
- Listes de blocage : une redirection vers une adresse interne est refusée.
- Export CSV : les formules sont neutralisées dans tous les cas.

### Sécurité : DHCP

- Fausses demandes relayées, routées ou renvoyées depuis un autre réseau : refusées.
- Un appareil ne peut plus prendre le nom ou l'adresse d'un autre en copiant son identifiant IPv6.
- Un réseau inondé ne bloque plus les autres. Recherche d'une adresse libre beaucoup plus rapide.

### Sécurité : haute disponibilité

- Une fausse réponse TLS à l'adresse de l'autre nœud ne compte plus comme un nœud vivant.
- Copie complète envoyée par morceaux : un gros journal d'audit ne bloque plus les baux.
- Une session fermée ou un code déjà utilisé ne redevient plus valable après une coupure entre les nœuds.

## 1.7.1

Mise à jour sans réglage à changer. En HA, mettez à jour les deux nœuds : les corrections du DHCP et du cluster ne valent
que si les deux les ont.

### Ce qui change pour vous

- **DHCP en HA, sans témoin ou avec un témoin par ping** : si l'autre nœud ne confirme pas, un bail sur une adresse de sa
  moitié n'est plus prolongé. Le client garde sa fin actuelle, puis reçoit une autre adresse. Avant, deux clients
  pouvaient recevoir la même IP après une longue coupure entre les nœuds. Si un nœud reste longtemps en panne, seule la
  moitié de la plage est utilisable. Avec un témoin en conteneur, le survivant prend toute la plage, comme avant.
- **`LEAZONE_CLUSTER_PEERS` ne doit contenir que les autres nœuds.** Un nœud qui y trouve sa propre adresse l'ignore et
  l'écrit dans ses journaux. Avant, il pouvait rester primaire en même temps que l'autre.
- Adresse de l'interface web : l'IP virtuelle et le port du cluster sont refusés (le nœud ne démarrait plus).
- Créer, rejoindre ou modifier un cluster : refusé si l'interface web de ce serveur occupe déjà le port du cluster (7443).
- Sauvegarde distante de plus de 32 Mo : signalée comme un échec, car elle ne pouvait pas être relue.

### Corrections : DNS

- Une réponse DNSSEC invalide n'est plus gardée que 30 s : une zone réparée remarche tout de suite.
- Clés DNSSEC introuvables un court moment : la zone n'est plus en panne jusqu'à la fin du cache.
- Résolution directe : les autres serveurs d'une zone sont essayés, puis ceux de la zone parente. Marche aussi sur un
  serveur en IPv6 seul.
- Paquet perdu vers un redirecteur : la question est renvoyée au bout d'une seconde.
- Un client limité reçoit encore les réponses déjà en cache.
- Vider le cache : une réponse demandée juste avant n'y revient plus.
- Mise à jour dynamique signée renvoyée pendant son traitement : plus de refus à tort.

### Corrections : DHCP et blocage

- Étendue supprimée, réservation renommée, domaine DNS changé : les noms des baux suivent, sur les deux nœuds.
- DHCPv6 : une réservation par MAC tient même quand la MAC de l'appareil n'est pas connue cette fois-là.
- DHCPv6 : de fausses adresses de relais publiques ne bloquent plus les vrais relais.
- Domaines accentués (`é`, `ç`…) dans les listes et les règles : enfin bloqués. Les nouvelles règles s'affichent en `xn--…`.
- Adresse d'une liste changée pendant son téléchargement : l'ancien contenu n'est plus gardé.
- Import Technitium : les enregistrements non pris en charge sont comptés et signalés.

### Corrections : haute disponibilité

- La bascule n'attend plus la fin d'une copie complète (jusqu'à 60 s).
- Une copie interrompue ne laisse plus la base sans contrôle des liens entre ses éléments.
- IP virtuelle rendue : le nœud ne l'annonce plus sur le réseau.
- Retour automatique au primaire préféré : il abandonne avant la fin du mandat du témoin, puis réessaie.
- Sessions, audit ou historique non envoyés à l'autre nœud : écrit dans les journaux.
- Sauvegarde SFTP : l'ancien fichier est gardé si le nouveau ne peut pas prendre sa place.

### Corrections : API et sécurité

- Un secondaire peut être redémarré depuis l'interface.
- Import Technitium interrompu : ce qui est déjà importé est appliqué et noté dans l'audit.
- Let's Encrypt : le compte est gardé après un échec ; délai fixe quand les requêtes DNS sortantes sont bloquées.
- Clé maître écrite en une fois : une coupure de courant ne laisse plus un fichier vide.
- Activation d'un code TOTP depuis deux onglets : le code vérifié est toujours celui qui est activé.
- Règles de sécurité ou SSO enregistrés malgré une erreur ensuite : notés dans l'audit.
- Page d'un client ouverte par son adresse IP : plus d'erreur 404 après un rechargement.

### Corrections : interface

- Une actualisation qui échoue garde la page et le formulaire en cours. La page *Cluster* prévient que l'état affiché
  peut être dépassé.
- Redirecteur désactivé puis déplacé tout de suite : il ne se réactive plus.
- Restauration : la réponse d'un fichier choisi avant n'est plus prise pour celle du nouveau.
- Statistiques : tous les nœuds restent proposés dans le choix du nœud.
- Journaux : un filtre absent de la liste reste visible et peut être retiré ; une erreur de « Charger plus » est affichée.
- Options et domaine d'une étendue : vérifiés avec les mêmes règles que le serveur.
- Zones secondaires illisibles : erreur affichée au lieu de « Aucune zone ». Textes anglais manquants ajoutés.

### Plus rapide

- Premier chargement de l'interface : fichiers compressés, pages et textes anglais chargés seulement quand il le faut.
- Blocage : environ 4 fois moins de mémoire, et une règle ajoutée ne recalcule plus toutes les listes.
- Tableau de bord, liste des utilisateurs, purge de l'audit, copie complète entre les nœuds : beaucoup moins de calcul.
- DHCP : recherche d'une adresse libre dans une plage pleine et mise à jour des noms DNS plus rapides.

## 1.7.0

Mise à jour sans réglage à changer. En HA, mettez à jour les deux nœuds et le témoin avant d'utiliser les nouveautés
(vues DNS, étendues IPv6…).

Contient aussi les corrections de la 1.6.2, jamais publiée seule, **dont des correctifs de sécurité** (détail dans
`CHANGELOG.md`). Refaites une sauvegarde après la mise à jour : les anciennes contiennent des codes de secours déjà utilisés.

### Nouveau : historique et annulation

- **Page *Historique*** (menu Système, administrateurs) : chaque modification de la configuration, avec son auteur, sa
  date et les valeurs avant et après. Gardée 90 jours par défaut, copiée sur les deux nœuds.
- **Annuler une modification**, après un aperçu. Une zone supprimée revient avec ses enregistrements. Si les mêmes
  éléments ont changé depuis, Leazone refuse et dit lesquels.
- **Revenir à un état précédent** : annule d'un coup tout ce qui a été fait depuis, tout ou rien.
- **Bouton *Annuler*** dans le message affiché après une suppression.
- Comptes, passkeys, jetons, clés, certificats, droits de copie des zones et règles de sécurité n'y sont jamais : une
  annulation ne redonne pas un accès retiré.

### Nouveau : DNS

- **Cache de secours** : si les redirecteurs ne répondent plus, Leazone donne la dernière réponse connue (RFC 8767),
  jusqu'à 1 jour après sa fin de vie. Réglable dans *Paramètres > DNS*.
- **Zones secondaires** : Leazone copie la zone d'un autre serveur DNS (AXFR, NOTIFY, TSIG) et répond à sa place, même
  après un redémarrage.
- **Transferts** : d'autres serveurs DNS peuvent copier une zone de Leazone, par adresse et/ou clé TSIG. Personne n'y est
  autorisé par défaut. Les clés TSIG ont un usage : mises à jour dynamiques ou transferts, jamais les deux.
- **Vues** : une réponse différente selon le réseau du client (ex. : VPN), pour les enregistrements A, AAAA et CNAME.
- **Blocage par service** : YouTube, TikTok, Discord, Roblox, ChatGPT et une trentaine d'autres en un clic, pour tout
  le réseau ou une partie, avec des horaires.
- **Recherche sécurisée** imposée pour Google, Bing, DuckDuckGo et YouTube.
- Une requête signée avec une clé TSIG invalide reçoit maintenant NOTAUTH.
- *Tester un domaine* dit quelle règle bloque ou redirige un nom.

### Nouveau : DHCP et appareils

- **Page *Appareils*** : tout ce que Leazone a vu (baux, réservations, DNS), avec fabricant, nom, note et étiquettes.
- **DHCPv6 avec attribution d'adresses** (facultatif) : étendues IPv6, exclusions, réservations par DUID ou MAC, relais,
  noms AAAA et PTR automatiques, baux partagés en HA. Sans étendue IPv6, rien ne change.
  Limites : pas de délégation de préfixe ni d'adresses temporaires ; Android n'utilise pas le DHCPv6, gardez le SLAAC.

### Nouveau : accès et sauvegardes

- **Connexion unique (SSO)** avec un fournisseur OpenID Connect (Authentik, Keycloak, Entra ID, Google Workspace…).
  Chacun lie son compte dans *Mon compte* ; un compte existant n'est jamais relié par son nom ou son e-mail. En option :
  création des comptes et rôles selon les groupes. Il reste toujours un administrateur avec un mot de passe.
- **Copies des sauvegardes hors du serveur** : stockage S3, serveur SFTP ou partage réseau monté, avec test, nombre de
  copies gardées et alerte en cas d'échec. Restauration directe depuis une copie distante.

### Interface

- **Paramètres : menu à gauche et recherche.** Les 8 onglets deviennent des rubriques. La recherche trouve un réglage
  par son nom ou un mot proche et l'affiche. Les anciens liens (`?tab=`) marchent toujours.
- **Certificat auto-signé : bandeau discret**, que l'on peut replier en un bouton de la barre du haut.
- **« Bien démarrer » en haut du tableau de bord** tant qu'il reste une étape, et il peut être masqué.
- **Mobile** : chiffres clés sur deux colonnes ; plus de tableaux coupés (journaux, interfaces, baux, réservations,
  DNSSEC, règles de blocage, redirecteurs, sauvegardes).
- **Anglais** : toute l'interface est traduite. Les messages envoyés par le serveur restent en français.

## 1.6.2

Version de corrections : aucun réglage à changer. En HA, mettez à jour le témoin aussi.

### Sécurité

- **Mot de passe changé = accès coupés à coup sûr.** Le nouveau mot de passe et la fermeture des sessions et jetons
  d'API se font en une seule fois (avant : une panne entre les deux laissait d'anciens accès ouverts).
- **Sauvegardes : les codes de secours déjà utilisés n'y sont plus** (avant : une restauration sur une installation
  neuve les rendait valables à nouveau). Refaites une sauvegarde après la mise à jour.
- **Restauration : une clé TSIG supprimée depuis la sauvegarde ne revient plus.** La vérification du fichier liste
  maintenant les comptes et les clés concernés.
- **Listes de blocage** : une adresse avec identifiants (`https://nom:motdepasse@…`) est refusée, car tous les comptes
  peuvent la lire. Une page web servie à la place d'une liste n'ajoute plus de faux domaines.
- **Journal d'audit** : les adresses d'import n'y montrent plus d'identifiants, et des essais de mot de passe en
  boucle ne le remplissent plus.
- **DNS : mémoire du cache limitée** aussi en taille (avant : seulement en nombre d'entrées).
- **Interface** : retour après connexion limité aux pages de Leazone, même avec une adresse piégée.

### Corrections : DNS

- Redirecteur conditionnel vers un domaine interne (`corp.local`) avec DNSSEC activé : plus d'erreur SERVFAIL.
- DNSSEC : les CNAME génériques (`*`) et les CNAME vers un domaine non signé sont bien validés.
- Récursion : un serveur mal configuré est sauté, le suivant est essayé.
- DoT : plus d'échec après une coupure de connexion.
- Cache vidé pour les domaines concernés quand un redirecteur change ; durée correcte des réponses vides après un CNAME.
- Un nom en liste blanche répond même si son CNAME mène à un domaine bloqué.
- Liste de blocage dont l'adresse change : téléchargée tout de suite, sur les deux nœuds.
- Import de zone avec remplacement : tout ou rien. Un mauvais fichier ne vide plus la zone.
- Import de zone : `$TTL 1h`, `$ORIGIN` relatif et enregistrements sur plusieurs lignes sont compris.
- Une étendue DHCP n'ajoute plus de zone inverse vide quand une zone plus large existe (elle cachait ses PTR).
- E-mail du SOA vérifié ; une valeur invalide déjà enregistrée ne bloque plus les réponses.

### Corrections : DHCP, réseau et certificats

- Réservation d'un appareil qui change d'identifiant client, libération d'un bail à travers un relais et fin de bail
  en HA : corrigées.
- L'IP virtuelle est remise si elle disparaît de la carte réseau du primaire.
- Certificats de courte durée renouvelés à temps ; l'alerte d'expiration suit leur durée.
- Notifications : alertes de nouveaux appareils corrigées.

### Corrections : haute disponibilité

- La synchronisation complète n'échoue plus quand un nom ou une IP a changé de fiche, et une panne au milieu ne perd
  plus la clé de chiffrement.
- Resynchronisation forcée : les changements non copiés sont gardés comme conflits.
- Les réglages du cluster sont de nouveau modifiables sur le nœud qui tient l'IP virtuelle.
- Un nœud sorti du cluster puis remis : ses changements deviennent des conflits au lieu de se mélanger.
- Témoin redémarré : il attend la fin réelle du dernier mandat avant d'en donner un autre. Au premier redémarrage
  après la mise à jour, une bascule peut prendre jusqu'à 60 s de plus.
- `reset-mfa`, `reset-password` et `reset-ui-allowlist` : refusées sur le secondaire, avec le nom du primaire.

### Corrections : interface

- Une saisie en cours n'est plus effacée quand une autre carte ou un autre admin enregistre ; alerte avant de quitter
  les pages Notifications et Let's Encrypt avec des changements non enregistrés.
- Mobile : import CSV, carte des adresses, personnalisation du tableau de bord et pieds de page ne débordent plus.
- Une erreur de chargement s'affiche comme telle (carte des adresses, statistiques, zones), pas comme des zéros.
- Serveur arrêté pendant l'ouverture d'une page : Leazone l'indique et reprend seul (avant : page d'erreur du navigateur).
- Statistiques : la dernière minute est enregistrée à l'arrêt.
- Champs masqués qui bloquaient l'enregistrement (cluster, sauvegardes), champs du SOA impossibles à vider : corrigés.
- Export CSV des baux : mêmes lignes que la recherche affichée.
- Schéma du cluster : lien du deuxième nœud vers le témoin, adresses longues.
- Journal d'audit : libellés manquants ajoutés. Textes anglais, pluriels et dates locales corrigés.
- Un mot de passe réinitialisé par un admin débloque aussi le compte.
- L'interface accepte l'accès par son adresse directe quand une adresse publique est réglée.

## 1.6.1

### Corrections

- **Toutes les pages prennent la largeur de l'écran.** Avant, seules les pages de données (baux, réservations,
  journaux, détail d'une zone, carte des adresses) le faisaient ; les autres restaient dans une colonne centrée.
  Les champs des formulaires gardent une largeur lisible (48rem au plus).
- **Tableau de bord : graphique en temps réel sans fausse chute.** Le dernier point était la minute en cours,
  incomplète : la courbe semblait chuter. Chaque point compte maintenant 60 s complètes et la courbe avance toutes
  les 10 s. API : `dns.series` de `GET /dashboard` et du flux `/events`.
- **Tableau de bord : plus de retard.**
  - Un redirecteur ajouté ou modifié ailleurs (autre onglet, autre nœud) apparaît tout de suite (avant : jusqu'à 15 s).
  - « Disponible » et « Moyenne » des redirecteurs tiennent compte de l'état actuel (avant : une mesure par minute ;
    un nouveau redirecteur affichait « — »).
  - « Bien démarrer » coche « Importer un certificat » dès l'import (avant : jusqu'à 5 min), et l'alerte d'écoute DNS
    suit le flux direct (avant : 10 s).
  - API : champs `forwarders[].config` et `setup` (`selfSignedCertificate`, `dnsListeners`) de `GET /dashboard`.

## 1.6.0

### Nouveautés

- **Fiche client** (`/clients/<MAC ou IP>`) : tout sur un appareil en une page. Bail, réservation, domaines les plus
  demandés, dernières requêtes DNS, domaines bloqués et historique DHCP. On l'ouvre en cliquant sur une IP (baux,
  journal DNS), une MAC (réservations) ou un client du tableau de bord.
- **Wake-on-LAN** : bouton « Réveiller » sur la fiche client et dans le menu des baux. Le paquet part vers l'adresse
  de diffusion du réseau de l'étendue (sur un réseau relayé, le routeur doit transmettre les diffusions dirigées).
  API : `POST /dhcp/wake`. Noté dans l'audit.
- **Carte des adresses d'une étendue** (*Étendues > Carte des adresses*, ou clic sur le remplissage) : une case par
  IP du réseau. Bail actif, offerte, réservée, libre, conflit, exclue, hors plage, passerelle. Recherche (IP, MAC,
  nom), filtre par légende, détail au survol et lien vers la fiche du client. Le tableau de bord y mène aussi.
- **Statistiques : comparaison avec la période d'avant.** Chaque chiffre clé (requêtes, pic, cache, NXDOMAIN,
  échecs, temps de réponse, attributions, refus, conflits) montre l'écart avec la période de même durée juste
  avant : ▲/▼ en %, ou en points pour les taux ; vert quand c'est mieux, rouge quand c'est moins bien. API :
  champ `previous` de `GET /stats`.
- **Tableau de bord personnalisable** (bouton « Personnaliser ») : afficher, cacher et ranger les blocs (chiffres
  clés, graphique, classements, types, étendues). Gardé dans le navigateur.
- **Cluster : schéma** des deux nœuds, du témoin et de l'IP virtuelle, avec l'état de chaque lien vu depuis ce
  nœud (vert : OK, rouge : coupé, gris : inconnu d'ici) et le nœud qui tient l'IP virtuelle.
- **Tableaux : lignes compactes** (bouton à droite des filtres) : une ligne par entrée, plus de lignes à l'écran.
  Réglage commun à tous les tableaux, gardé dans le navigateur.
- **Blocage selon l'heure** (*Blocage > Où bloquer*) : une règle peut ne s'appliquer qu'à certains jours et heures
  (ex : VLAN des enfants bloqué de 21 h à 7 h). Passage de minuit géré, heure du serveur (`TZ`). Hors de ces heures,
  la règle moins précise suivante ou le réglage par défaut s'applique. API : champ `schedule` des règles.
- **Interface en anglais (début)** : choix de la langue sur la page de connexion (icône en haut à droite) et dans le menu du
  compte (*Langue*), gardé dans le navigateur ; le français reste la langue par défaut. Traduits : menus, barre du
  haut, connexion et double vérification, bandeaux, tableaux (recherche, pages, sélection), palette ⌘K, tableau de
  bord et page *Baux* ; dates et nombres au format anglais. Les autres pages et les messages d'erreur envoyés par
  le serveur restent en français pour l'instant (un texte non traduit s'affiche en français).
- **Résolution récursive** (*Paramètres > DNS*, désactivée par défaut) : Leazone peut résoudre les noms lui-même
  depuis les serveurs racine, sans redirecteur. Les redirecteurs globaux sont alors ignorés, les conditionnels
  restent utilisés. Protégé contre l'empoisonnement (contrôle de la zone de chaque réponse, port et identifiant au
  hasard) et les boucles. Il faut une sortie UDP/TCP 53 vers Internet. API : champ `recursive` de `/dns/settings`.
- **DHCPv6 sans état** (en bas de la page *Étendues*) : donne aux appareils IPv6 les serveurs DNS et le domaine de
  recherche (RFC 3736), sur les interfaces choisies ou par relais. Pas d'attribution d'adresses (SLAAC s'en
  charge ; le routeur doit mettre le drapeau O dans ses annonces). Port UDP 547. API : `GET/PUT /dhcp/v6`.
- **Tests de l'interface web** (Vitest, `cd web && npm test`) : adresses, carte des étendues, horaires de blocage,
  disposition du tableau de bord, fiche client, écarts des statistiques, détection du serveur injoignable. Lancés
  par la CI.
- **Bandeau « serveur injoignable »** : barre rouge en haut de l'interface quand Leazone ne répond plus (serveur
  arrêté, réseau coupé, reverse proxy en 502/503/504), avec l'heure de la coupure et un nouvel essai automatique
  (3 s, 5 s… puis toutes les 30 s). Au retour du serveur, la barre disparaît et la page se recharge toute seule.
- **Alerte « nouvel appareil »** (*Paramètres > Notifications*, désactivée au départ) : un message quand une MAC
  jamais vue prend une adresse DHCP (pas celles qui ont une réservation). Les appareils déjà là au premier
  démarrage de cette version sont appris sans alerte ; au-delà de 5 nouveaux d'un coup, un seul message les liste.
  Badge « nouveau » dans les baux (vu depuis moins de 24 h) et date du premier bail sur la fiche client.
  API : `GET /dhcp/devices`, `GET /dhcp/devices/{mac}`.
- **Alerte de nouvelle version** : une fois par jour, Leazone regarde sur GitHub la dernière version publiée. Les
  administrateurs voient « Leazone X disponible » en bas du menu, et l'alerte « Nouvelle version disponible » part
  par les canaux de notification. Rien n'est téléchargé ni installé. Désactivable dans *Paramètres > Général >
  Mises à jour* (bouton « Vérifier maintenant »). API : `GET /system/update`, `POST /system/update/check`.

## 1.5.1

### Corrections

- **DoH : SERVFAIL au hasard.** Quand le serveur DoH fermait une connexion gardée ouverte au moment où une requête
  partait dessus, la requête échouait tout de suite (Go ne renvoie pas un `POST` de lui-même) : SERVFAIL en quelques
  ms, ou passage inutile au redirecteur suivant. La requête est maintenant renvoyée une fois, sur une nouvelle
  connexion.
- **Journaux : cause des échecs de résolution.** Quand aucun redirecteur ne répond, Leazone écrit un avertissement
  « DNS: aucun redirecteur n'a répondu » avec l'erreur de chaque redirecteur (au plus un message toutes les 10 s).

## 1.5.0

### Nouveautés

- **Alertes** (*Paramètres > Notifications*) : webhook (compatible Slack/Mattermost/Discord), ntfy, e-mail (SMTP)
  et syslog. Bascule HA, autre nœud ou témoin injoignable, étendue presque pleine, redirecteur en panne, certificat
  bientôt expiré, liste de blocage ou sauvegarde en échec ; message « résolu » et délai anti-répétition.
- **Mises à jour DNS dynamiques signées TSIG (RFC 2136)** pour cert-manager, external-dns, acme.sh, nsupdate :
  clés par zone, limitables à des noms et des types (*Paramètres > DNS > Clés TSIG*).
- **Jetons d'API limités à des zones DNS** : ils ne lisent et ne modifient que les enregistrements de ces zones.
- **Enregistrements CAA, HTTPS et SVCB.**
- **DHCP : démarrage réseau (PXE)** par étendue, **classes de clients** (options 60, 77, 93, début de MAC) avec
  préréglages BIOS/UEFI, options par réservation, et mode **« clients connus seulement »**.
- **Réservations : import/export CSV** (aperçu ligne par ligne, tout ou rien) et bouton **« Prochaine IP libre »**
  avec alerte si l'adresse est déjà prise.
- **Baux : export CSV**, et liens « Requêtes DNS de ce client » / « Historique DHCP ».
- **Journal DNS : nom d'hôte du client** sous son IP, et **« Autoriser ce domaine »** sur les requêtes bloquées.
- **Tableaux** : pagination (25 à 250 lignes), sélection de lignes et **suppression groupée** (enregistrements DNS,
  règles de blocage, réservations), message d'erreur avec bouton « Réessayer ».
- **Confort** : confirmation avant de perdre une saisie, titre d'onglet par page, pleine largeur sur les pages de
  données, colonnes adaptées aux petits écrans, raccourcis `/` (recherche) et `n` (nouveau), lien « Aller au
  contenu » et meilleur contraste des lignes désactivées.

### Sécurité

- **Go 1.26.12 et `golang.org/x/net` v0.64.0** : corrige GO-2026-7049, GO-2026-7051 et GO-2026-7052 (net/http).
- **Import de zone : `$GENERATE` refusé** et import limité à 100 000 enregistrements. Quelques lignes suffisaient
  à créer des millions d'enregistrements et à saturer la mémoire (import de zone ou depuis Technitium).
- **DNSSEC : coût de la validation borné** (attaques « KeyTrap » CVE-2023-50387 et CVE-2023-50868) : 4 clés
  essayées par signature, 8 vérifications par ensemble, 8 NSEC3 par preuve de non-existence.
- **DHCP relayé : un client d'un réseau relayé ne peut plus se faire passer pour le relais** (faux giaddr) pour
  vider le pool d'un autre VLAN ou y prendre des noms DNS.
- **DHCP : limite de débit plus robuste**. Un giaddr inconnu n'a plus son propre compteur (des giaddr au hasard
  remplissaient la table et bloquaient tout le DHCP), et le compteur d'un relais dépend de l'interface d'arrivée.
- **DNS dynamique : un client ne peut plus prendre le nom d'une réservation**, même quand l'appareil réservé est
  éteint. La réservation reprend son nom à un client qui l'avait pris avant.
- **Cluster : réappliquer ou ignorer un conflit demande une nouvelle vérification (step-up)**, comme « tout
  réappliquer ». Un conflit peut réécrire des comptes, des jetons ou la politique de sécurité.
- **Restauration : une sauvegarde de cette installation** (même clé de données) **ne fait plus revenir, actifs, des
  comptes supprimés depuis**, même quand tous les comptes ont été recréés.
- Suppression du dernier facteur MFA : deux suppressions en même temps ne peuvent plus retirer les deux derniers.
- DNS TCP : la limite de connexions par client compte une adresse IPv6 par /64.
- Journal DHCP : le nom d'hôte envoyé par le client est nettoyé (caractères de contrôle, 64 caractères au plus).
- Import Technitium : les redirections HTTP ne sont plus suivies (elles renvoyaient le jeton ou le mot de passe).
- **Bascule HA (témoin conteneur) : une machine qui prend l'adresse du pair** avec un certificat quelconque ne
  bloque plus la bascule ; le bail du témoin empêche toujours deux primaires.
- **Blocage des mots de passe par réseau client** : 5 échecs par compte et par réseau, 25 par compte au total. Un
  inconnu ne peut plus bloquer un compte depuis une seule adresse.
- **Journaux** : couper la journalisation ou réduire la rétention demande une nouvelle vérification (comme la
  purge) ; un jeton d'API ne peut plus le faire.
- Image Docker : Go 1.26.12.
- Mises à jour DNS : un message avec deux signatures TSIG est refusé (la seconde, non vérifiée, aurait donné les
  droits d'une autre clé) ; modifier une clé demande une nouvelle vérification ; le cache anti-rejeu est par clé.
- Réservations : les options et le démarrage réseau d'une réservation demandent le droit de configuration (comme
  sur une étendue), et sont notés dans l'audit.
- Exports CSV : une cellule qui commence comme une formule (`=`, `+`, `-`, `@`) est neutralisée.
- Notifications : un mot de passe ou jeton enregistré ne suit plus un changement d'adresse, de compte ou de
  chiffrement du canal ; il faut le saisir à nouveau.

## 1.4.4

### Nouveautés

- **Journal DNS : filtre « Alias (CNAME) »**. Il garde les requêtes dont la première réponse est un CNAME, quel que
  soit le type demandé. Le filtre « Type » sur CNAME restait presque toujours vide : les clients demandent A, AAAA
  ou HTTPS, et le CNAME arrive dans la réponse. API : `GET /logs/dns?cname=true`.
- Journal DNS : « Type » devient **« Type demandé »** (colonne et filtre). Petites bulles d'aide « ? » sur
  « Type demandé », « Première réponse » et le nouveau filtre.
- Santé des redirecteurs (tableau de bord et statistiques) : un redirecteur DoH affiche son **IP de bootstrap**
  (« DoH · via 192.0.2.10 ») : deux redirecteurs avec la même URL se distinguent.

### Corrections

- **Baux : le tableau dépassait à droite** et cachait le menu « … » des actions. Le nom DNS passe sous le nom
  d'hôte (une colonne de moins, toujours cherchable), les noms trop longs sont coupés (nom complet au survol), et
  le nom du VLAN n'est plus répété quand il est identique à celui de l'étendue.

## 1.4.3

### Corrections

- **Redirecteur de secours affiché « en panne » alors qu'il fonctionne.** L'état d'un redirecteur ne venait que du
  trafic réel ; un redirecteur de secours n'en reçoit que si ceux d'avant échouent, donc un seul échec passé restait
  affiché pour toujours. Leazone vérifie maintenant lui-même les redirecteurs actifs (toutes les 30 s s'ils sont en
  échec, toutes les 5 min sinon), et le bouton « Tester » met à jour l'état affiché.
- Un redirecteur n'est plus compté en échec quand c'est le délai total de la requête, épuisé par les redirecteurs
  précédents, qui l'a coupé.

## 1.4.2

### Corrections

- **Arcane (et autres outils de mise à jour) ne signalaient pas les nouvelles versions.** `compose/single.yml` et
  `compose/witness.yml` contenaient `build:` en plus de `image:` : Arcane prend un tel service pour une image
  construite sur place et ne vérifie jamais le registre. `build:` passe dans des fichiers à part
  (`compose/single.build.yml`, `compose/witness.build.yml`), à ajouter seulement pour construire l'image soi-même.
  Installations existantes : retirez les lignes `build:` et `context: ..` de votre fichier compose.

## 1.4.1

### Dépendances

- Interface web : vite 8.4.0, lucide-react 1.84.0 (icônes vérifiées sur les pages).
- Dependabot ne propose plus les versions majeures de TypeScript (7 est incompatible avec `openapi-typescript`, qui
  génère les types de l'API) ni de `@types/node` (le build tourne sous Node 22).

## 1.4.0

### Nouveautés

- **Page *Statistiques*** : historique DNS et DHCP du nœud sur 24 h, 7, 30 ou 90 jours.
  - DNS : requêtes par origine de la réponse, heure de pointe, codes de réponse, types de requêtes, temps de réponse
    (médiane et 95 %), top domaines, clients (avec le nom du bail DHCP) et bloqués.
  - DHCP : événements par type et remplissage de chaque étendue dans le temps.
  - Types de requêtes : part, évolution dans le temps, lien vers les journaux filtrés par type.
  - Redirecteurs : disponibilité et temps de réponse de chacun (relevé chaque minute).
  - Onglet *Haute disponibilité* (en cluster) : bascules, temps passé primaire, pair et témoin joignables, baux
    servis par chaque nœud.
  - En cluster, vue **tout le cluster** (les deux nœuds additionnés) ou d'un seul nœud.
  - Export CSV. API : `GET /stats` (`period`, `node`).
  - Un résumé par heure est gardé 90 jours dans `/data/logs.db`. Sans journalisation DNS, aucun nom n'y est écrit.
- **Tableau de bord** : temps de réponse (médiane et 95 % sur 24 h), part de NXDOMAIN, types de requêtes, carte
  *Redirecteurs* (état, disponibilité et latence sur 24 h), carte HA enrichie (dernière synchro, baux servis par
  chaque nœud), nom du bail DHCP des top clients, lien vers les statistiques. Les chiffres sur 24 h ne repartent plus
  de zéro après un redémarrage.

### Corrections

- Tableau de bord : un nœud **secondaire** avec un témoin conteneur affichait « Témoin injoignable » alors qu'il ne
  contacte pas le témoin (seul le primaire le fait). Il affiche maintenant « Témoin suivi par le primaire ».

### CI et publication

- CI plus rapide : jobs en parallèle, image construite une seule fois avec cache, un seul run par commit, run en
  cours annulé par un nouveau push.
- Publication : l'image est construite pendant les tests, puis publiée depuis le cache.

## 1.3.2

### Corrections

- **« Baux actifs » restait à 0** (tableau de bord, pages Étendues et VLAN) quand les clients avaient une
  **réservation hors de la plage** d'adresses : ces baux n'étaient pas comptés. Ils le sont maintenant. Le taux de
  remplissage, lui, compte toujours seulement la plage.

### Nouveautés

- **Baux : colonne « Nœud » en cluster.** Elle montre le nœud qui a donné ou renouvelé chaque bail, utile en
  partage 50/50. On peut trier et chercher dessus. Champ `servedBy` dans `GET /dhcp/leases`.

## 1.3.1

### Corrections (haute disponibilité)

- **Un nœud qui vient de rejoindre un cluster pouvait effacer la configuration de l'autre.** S'il démarrait avant que
  le serveur configuré n'active le cluster, il devenait primaire alors qu'il n'avait encore rien reçu (témoin « ping »,
  ou historique local non vide après un premier démarrage). Le serveur configuré le suivait ensuite et prenait sa
  configuration vide (DNS et DHCP arrêtés, ancienne configuration rangée en « conflits »). Désormais :
  - un nœud sans aucun compte ne devient jamais primaire, ni seul ni par *Promouvoir ce nœud* (raison affichée sur
    la page Cluster) ;
  - un nœud configuré refuse la configuration d'un primaire qui n'a aucun compte, et garde la sienne.
- README : les commandes `docker exec` utilisent `/leazone` (le binaire n'est pas dans le `PATH` de l'image).

### Nouveautés

- **Passkeys sur plusieurs adresses** (*Paramètres > Sécurité > Adresses des passkeys*) : avec un domaine commun
  (RP ID, ex. `mondomaine.lan`), une même passkey marche sur chaque nœud et sur l'IP virtuelle. Seules les adresses
  listées sont acceptées.
- **Cluster > Conflits > Tout ignorer** : ignore d'un coup tous les conflits en attente de ce nœud (audit
  `cluster.conflict.dismiss_all`). API : `DELETE /cluster/conflicts`.
- **Cluster > Conflits > Tout réappliquer** : applique sur le primaire tous les conflits en attente, dans l'ordre où
  ils ont été faits, en une fois (tout ou rien ; l'erreur nomme la modification en cause). Revérification d'identité
  demandée, audit `cluster.conflict.reapply_all`. API : `POST /cluster/conflicts/reapply`.
- Un conflit réappliqué depuis le secondaire est noté « réappliqué » (il apparaissait « ignoré »).

## 1.3.0

### Nouveautés

- **Certificat Let's Encrypt** (*Paramètres > HTTPS*), comme dans mirador-stack : défi DNS chez deSEC,
  Cloudflare, OVHcloud, Gandi, Infomaniak ou CSC. Le serveur n'a pas besoin d'être joignable depuis Internet.
  Avancement étape par étape, renouvellement automatique 30 jours avant l'échéance, secrets chiffrés, demande et
  résultat dans le journal d'audit. En HA, seul le primaire fait la demande ; le certificat est répliqué.
- Migration `0006_acme` : nouvelle source de certificat `acme` (retour arrière : `leazone migrate down --to 5`
  supprime le certificat Let's Encrypt, un certificat auto-signé est recréé).

### Corrections

- Interface web : après une mise à jour de Leazone, un onglet resté ouvert affichait « Unexpected Application
  Error! error loading dynamically imported module » en changeant de page (fichier de l'ancienne version). La page
  se recharge maintenant toute seule une fois ; sinon un message clair propose de la recharger.

## 1.2.1

Nettoyage après le passage de la haute disponibilité dans l'interface.

- Fichiers retirés : `compose/ha-node1.yml`, `compose/ha-node2.yml` et `compose/.env.ha.example`. Tous les nœuds
  utilisent `compose/single.yml` ; le cluster se crée dans la page *Cluster*.
- `compose/witness.yml` et le README décrivent seulement la méthode par l'interface.
- Les variables `LEAZONE_CLUSTER_*`, `LEAZONE_WITNESS`, `LEAZONE_VIP*`… restent lues (installation automatisée) :
  un cluster déjà réglé par variables continue de fonctionner si vous gardez votre propre fichier compose.

### Dépendances (propositions Dependabot)

- Go : `prometheus/client_golang` 1.25.0, `fxamacker/cbor` 2.10.0.
- Interface web : `react-router` 8, `vite` 8, `@vitejs/plugin-react` 6, `@simplewebauthn/browser` 14,
  `@tanstack/react-table` 9 (tableaux adaptés à la nouvelle API : tri et recherche inchangés).
- GitHub Actions : nouvelles versions majeures (checkout, setup-go, setup-node, actions Docker, cosign).

## 1.2.0

Tout se règle dans l'interface web : le compose n'a plus besoin de variables ni de secrets.

### Nouveautés

- **Premier démarrage** : la page web crée le compte administrateur (nom et mot de passe choisis). Elle demande le
  **code d'installation** affiché dans `docker logs leazone` (ou `leazone admin setup-code`) : personne d'autre ne
  peut créer ce compte. Plus de mot de passe généré dans les journaux.
- **Paramètres > Général** : adresse publique, reverse proxies de confiance, niveau des journaux (sans
  redémarrage), port de l'interface web de ce nœud (redémarrage automatique), bouton *Redémarrer Leazone*.
- **Paramètres > Sauvegarde** : sauvegardes automatiques activées et mot de passe choisi dans l'interface.
- **Haute disponibilité dans l'interface** : *Cluster > Créer un cluster* (clé générée par Leazone, code d'adhésion,
  clé du témoin), *Rejoindre un cluster* depuis la page de premier démarrage du second serveur, *Modifier* et
  *Quitter le cluster*. Un seul fichier compose pour tous les nœuds (`compose/single.yml`).
- **Témoin par ping : jusqu'à 3 adresses** (`ping:IP1,IP2`, ex : passerelle et NAS). Un nœud se met de côté
  seulement si aucune ne répond : la panne d'une passerelle ne bloque plus la bascule.

### À savoir avant la mise à jour

- Les variables d'environnement restent prises en compte et passent **avant** l'interface (qui les montre en
  lecture seule). Au premier démarrage, leurs valeurs (adresse publique, proxies, niveau des journaux, port de
  l'interface, mot de passe des sauvegardes) sont copiées dans la base : vous pouvez ensuite les retirer.
- Les clusters montés avec `ha-node1.yml` / `ha-node2.yml` continuent de fonctionner sans changement.
- `compose/single.yml` ne monte plus le secret `admin_password` (inutile une fois le compte créé).
  `LEAZONE_ADMIN_PASSWORD_FILE` marche encore pour une installation automatisée.
- API : nouveaux états de session `setup_required` et `cluster_syncing` ; nouvelles routes `/setup`,
  `/settings/general`, `/settings/node`, `/cluster/setup`, `/cluster/credentials`, `/system/restart`.

## 1.1.1

Correction de 64 bugs trouvés par une nouvelle revue complète (DNS, DHCP, haute disponibilité, connexion, API,
audit, sauvegarde, import, interface, publication). Chaque correctif a son test.

### À savoir avant la mise à jour

**Haute disponibilité : mettez à jour les 3 hôtes à la suite** (témoin, nœud 1, nœud 2), comme d'habitude.
- Le protocole reste compatible pendant la mise à jour. La page Cluster peut afficher « même version de
  configuration mais contenu différent » tant que les nœuds n'ont pas la même version : c'est normal.
- La bascule automatique vers le nœud préféré prend environ 1 s de plus (marge contre deux primaires).
- Une durée de bail témoin trop courte (5 heartbeats ou moins) est relevée automatiquement au démarrage.

**IP virtuelle sur une interface au nom long** (13 caractères ou plus, ex. `enp0s31f6.100`)
- La VIP porte maintenant le libellé `leazone:vip`. Une VIP posée par une ancienne version sur une telle interface
  n'est pas reconnue : après la mise à jour, retirez-la une fois à la main sur le nœud secondaire
  (`ip addr del <VIP> dev <interface>`).

**Connexion**
- Un utilisateur qui a un second facteur (TOTP ou passkey) doit toujours le donner, même si son rôle n'y est pas
  obligé. Si son seul facteur n'est plus autorisé par la politique (TOTP sous « passkey uniquement »), il donne
  d'abord son code TOTP puis enregistre une passkey.
- Changer la politique de sécurité ferme les sessions concernées, y compris celles en cours de connexion.
- Baisser la durée maximale de session raccourcit aussi les sessions déjà ouvertes.
- API : un mauvais mot de passe, code ou passkey renvoie maintenant le type `urn:leazone:bad-credentials` (toujours
  en 401). `urn:leazone:unauthenticated` veut dire « session absente ou expirée ».

**Configuration**
- Valeurs maintenant refusées au démarrage : ports hors de 1–65535 (`dhcp_port` jusqu'à 65534), `log_level`
  inconnu, adresse de pair ou de témoin sans hôte. En HA, `NODE1_IP` / `NODE2_IP` absents de `compose/.env`
  arrêtent le démarrage avec un message clair.

**Journal des requêtes**
- Au premier démarrage, `logs.db` est compacté une fois (peut prendre quelques secondes sur une grosse base). Il
  rétrécit ensuite après une purge, et la taille affichée est la taille réelle sur le disque.

**Enregistrements TXT**
- Les `\` et `"` saisis sont maintenant envoyés tels quels. Un TXT importé avant cette version et qui contient ces
  caractères peut apparaître doublement échappé : vérifiez-le et corrigez-le si besoin.

### DNS et DNSSEC
- Validation : un faux NXDOMAIN fabriqué avec les preuves authentiques de la zone parente était accepté (AD=1) ;
  il est refusé (SERVFAIL).
- Validation : une requête de type CNAME vers un CNAME signé, et une redirection DNAME signée, ne donnent plus
  SERVFAIL.
- Une requête DS à l'apex d'une zone enfant locale est servie par la zone parente locale.
- Zone signée : une requête de type NSEC ou RRSIG reçoit l'enregistrement, plus un NODATA contradictoire.
- CNAME local vers un nom extérieur : SERVFAIL si la cible ne répond pas (au lieu d'un CNAME seul), et le
  NXDOMAIN de la cible est transmis avec son SOA.
- Fermer l'outil de test de résolution ne fait plus échouer les requêtes des clients pour le même nom, et ne
  marque plus le redirecteur en panne.
- Un écouteur arrêté juste après son démarrage libère bien le port 53.
- Un rechargement de la configuration DNS qui échoue est retenté (1 s, puis jusqu'à 1 min).
- Blocage : les règles cosmétiques AdBlock (`site.com##.pub`) ne bloquent plus tout le domaine.

### DHCP
- Un client derrière un relais renouvelle son bail à T1 (unicast), au lieu d'attendre T2.
- DNS automatique : les enregistrements sont bien retirés quand un bail expire chez le pair, quand une adresse
  expirée est reprise par un autre client, et quand l'option 61 apparaît ou disparaît. Un client qui change de
  nom obtient son nouveau nom.
- Le serveur ne distribue plus ses propres adresses, ni la VIP, ni l'adresse des nœuds du cluster.
- OFFER et ACK ne partent plus vers une adresse `ciaddr` quelconque.
- Un paquet sans adresse MAC ni option 61 est ignoré (il pouvait obtenir une adresse en quarantaine).
- Client-id et options en hexadécimal : les valeurs invalides (`1g:2h`) sont refusées.
- Adresse réservée en conflit : le journal le dit, au lieu de « pool exhausted ».

### Haute disponibilité
- Supprimer une passkey déjà utilisée, supprimer son utilisateur ou réinitialiser sa MFA échouait (même sur un
  nœud seul) : corrigé.
- Un témoin qui a perdu son état ne peut plus faire reculer l'epoch ni élire un nœud en retard.
- Un nœud qui revient ne distribue aucune nouvelle adresse avant d'avoir reçu les baux de l'autre nœud, y compris
  au démarrage. L'échange des baux attend que les nouvelles étendues soient connues.
- Deux nœuds coupés qui ouvrent le même numéro d'epoch sont détectés : les écritures du perdant sont gardées comme
  conflits.
- La purge d'audit d'un nœud ne supprime plus de lignes chez l'autre.
- L'utilisation d'un jeton d'API sur le secondaire ne bloque plus le retour automatique du primaire.
- Les suppressions faites pendant l'absence de l'autre nœud (verrouillages de compte…) ne reviennent plus.
- Versions mixtes : le secondaire n'interroge plus le primaire en boucle.
- Un DHCPACK n'attend jamais plus de 500 ms la réplication du bail.
- Marge de sécurité accrue contre deux primaires simultanés ; erreurs de changement de rôle traitées.

### Connexion, API et audit
- Un utilisateur non admin avec un TOTP pouvait se connecter avec le mot de passe seul sous la politique
  « passkey uniquement » : corrigé (voir plus haut).
- Chaîne d'audit : une réécriture complète sans signature, ou une fausse ancre de purge, sont maintenant détectées.
- Les échecs de passkey sont limités comme les échecs de connexion (plus de remplissage du journal d'audit).
- Un enrôlement TOTP commencé avant le passage à « passkey uniquement » ne peut plus être terminé.
- Code de secours : il n'est plus consommé si la connexion échoue, et il est refusé sur un compte sans facteur
  autorisé.
- La réinitialisation MFA d'un compte ferme vraiment ses sessions, ou échoue.
- Un en-tête `Authorization` non-Bearer (proxy en Basic) n'est plus refusé ; `bearer` accepté sans tenir compte de
  la casse.
- Journal d'audit : curseur invalide → 422 (au lieu de 500), `limit` plafonné à 500.
- Suppression d'une passkey inconnue → 404 ; la spécification OpenAPI suit les handlers.
- Import d'un certificat pas encore valide refusé avec un message clair.

### Sauvegarde, import et système
- Une sauvegarde contenant un texte qui commence par un saut de ligne (ex. certificat) ne pouvait plus être
  restaurée : corrigé, et chaque sauvegarde est relue après sa création.
- Restauration possible quand des valeurs uniques ont changé de ligne (ex. deux réservations échangées) ; le test
  à blanc fait maintenant la vraie restauration puis l'annule.
- `leazone restore --password-file pw.txt sauvegarde.yaml` marche (les deux fichiers étaient inversés).
- Une restauration de plus de 30 s ne fait plus échouer la commande.
- Arrêt propre : les requêtes en cours ont leur délai de 5 s et les dernières entrées du journal sont écrites.
- Import Technitium :
  - une erreur de Technitium ne laisse plus de zone vide qui fait autorité ;
  - zones et enregistrements désactivés restent désactivés (ou sont ignorés, avec une ligne au rapport) ;
  - liste de recherche, routes statiques, PXE et TFTP importés (options 119, 121, 66/67, 150) ; ce qui ne peut pas
    l'être est signalé ;
  - réservations vérifiées dès l'aperçu, session Technitium fermée à la fin.

### Interface
- Session MFA expirée : retour à la connexion, au lieu de « Code incorrect » en boucle.
- Un mauvais code TOTP ou une passkey refusée n'affiche plus « Session expirée ».
- Enregistrements SRV et MX : un champ à 0 n'est plus vidé à l'édition.
- Modules : impossible d'éteindre DNSSEC par erreur quand l'état n'a pas pu être chargé.
- Import de zone : limite de taille alignée sur celle du serveur.
- Les erreurs de validation affichent le champ en cause ; le filtre « Client » du journal DNS est vérifié pendant la
  frappe.
- Durée de bail DHCP : plus d'arrondi silencieux (unité « secondes » ajoutée).
- Réseaux autorisés : une adresse IP seule est acceptée.

### Publication (CI)
- L'image est contrôlée (taille) et signée avant de recevoir ses tags.
- `latest` ne bouge que pour la version la plus haute (publier une 1.0.x après une 1.1.0 ne le fait plus reculer).

## 1.1.0

Version de sécurité : correction de toutes les failles trouvées par une revue de sécurité complète (DNS, DHCP,
haute disponibilité, authentification, API, sauvegarde, interface, publication). Chaque correctif a son test.

### À savoir avant la mise à jour

**Haute disponibilité : mettez à jour les 3 hôtes ensemble.**
- Le protocole de cluster passe en 2.0 (clés dérivées par Argon2id) : un nœud 1.x et un nœud 1.1 ne se parlent plus.
  Mettez à jour à la suite le témoin, le nœud 1 puis le nœud 2 (`docker compose ... pull` puis `up -d`).
- Pendant ces quelques secondes : pas de split-brain (un nœud qui voit l'autre refuser ses certificats reste
  « incompatible », un primaire qui perd le témoin redevient secondaire). DNS reste servi, DHCP renouvelle les baux
  existants ; la configuration est en lecture seule et l'IP virtuelle peut manquer.
- Le témoin a maintenant sa propre clé et ne reçoit plus la clé de cluster. Un témoin qui reçoit encore
  `LEAZONE_CLUSTER_KEY_FILE` marche, avec un avertissement « SÉCURITÉ ». Migration (nouveau `compose/witness.yml`) :
  1. hôte 1 : `docker compose -f compose/ha-node1.yml --env-file compose/.env exec -T leazone /leazone cluster witness-key > witness_key`
  2. `scp witness_key <hôte3>:<dossier>/compose/secrets/witness_key && rm witness_key`
  3. hôte 3 : `docker compose -f compose/witness.yml up -d && rm compose/secrets/cluster_key`
- Une clé de cluster faible (moins de 32 octets aléatoires) est acceptée avec un avertissement.
  Pour en générer une : `openssl rand -base64 32` ou `leazone cluster gen-key`.

**DHCP**
- Relais : une requête relayée envoyée depuis un réseau servi en direct (un poste qui forge `giaddr`) est ignorée.
  Si votre relais est lui-même sur un réseau servi en direct et envoie depuis une autre adresse que `giaddr`,
  ajoutez cette adresse dans les *agents relais supplémentaires* de l'étendue. Un relais sur un réseau routé marche
  sans changement.
- Les options 82.5 et 118 ne sont suivies que si le relais est listé dans les *agents relais supplémentaires* de
  l'étendue visée ; sinon l'étendue est choisie d'après `giaddr`.
- INFORM : pas de réponse si l'adresse du client n'est pas dans le réseau de son étendue.
- Limites anti-inondation : 10 requêtes d'affilée puis 1/s par MAC, 200/s par interface ou relais.
- Les noms `wpad`, `isatap` et `localhost` envoyés par un client ne sont plus enregistrés dans le DNS
  (une réservation peut les garder).

**DNS**
- `100.64.0.0/10` (CGNAT) n'est plus dans les réseaux de récursion par défaut (sans effet si vos réglages DNS sont
  déjà enregistrés).
- `0.0.0.0` et `::` sont refusés comme adresses d'écoute supplémentaires ; une ancienne config qui les contient est
  ignorée avec un avertissement.
- Clients hors des réseaux autorisés : ANY ne renvoie qu'un type d'enregistrement, et au-delà de 20 réponses/s par
  /24 ou /56 les réponses sont tronquées ou ignorées. Le réseau local n'est jamais limité.
- Réponses UDP limitées à 1232 octets (au-delà, le client repasse en TCP). Au plus 1000 requêtes récursives en cours
  (100 par client) et 512 connexions TCP (32 par adresse).
- Les noms DHCP peuvent mettre jusqu'à 2 s à apparaître (rechargements regroupés).
- Leazone écoute aussi sur les IPv6 globales des interfaces où le DNS est activé : filtrez le port 53 au pare-feu.

**Connexion et comptes**
- Passkeys : sans `LEAZONE_PUBLIC_URL`, le nom tapé dans le navigateur doit être exactement le RP ID. Si vous avez un
  RP ID parent (ex. `mondomaine.lan`), réglez `LEAZONE_PUBLIC_URL=https://leazone.mondomaine.lan`.
- Jetons d'API : révoqués quand le rôle change ou que la politique MFA devient plus stricte ; refusés tant que le
  propriétaire n'a pas le facteur exigé.
- Opérateurs : ils ne peuvent plus mettre le blocage en pause, modifier les listes de domaines ni lancer la mise à
  jour des listes (réservé aux admins).
- Un compte sans facteur doit retaper son mot de passe pour ajouter une passkey, un TOTP ou un jeton si sa session a
  plus de 5 minutes. Après passage à « passkey uniquement », un compte qui n'a qu'un TOTP donne un code TOTP avant
  d'enregistrer sa passkey.
- Le cookie de session et le jeton CSRF changent à la fin de la connexion (les clients d'API par cookie doivent
  reprendre le `csrfToken` renvoyé).
- Au plus 4 vérifications de mot de passe à la fois ; au-delà de 2 s d'attente, réponse 429.

**Audit**
- Nouveau réglage de conservation, 365 jours par défaut : au premier démarrage, les lignes plus anciennes sont
  supprimées. Pour garder plus, réglez *Paramètres > Sécurité > Conservation du journal d'audit* (jusqu'à 3650 jours).
- Les nouvelles lignes sont signées (HMAC) ; les anciennes restent valides. Gardez les journaux du conteneur : les
  lignes `audit chain head` permettent de voir une suppression des dernières lignes.

**Sauvegarde, fichiers et socket**
- Restauration d'une sauvegarde de la même installation : un compte supprimé depuis revient désactivé et sans jeton ;
  un mot de passe changé, un compte désactivé ou un rôle abaissé depuis gardent leur valeur actuelle. Le résultat
  liste ces comptes. Une sauvegarde d'une autre installation est restaurée comme avant.
- `serve` et `witness` créent leurs fichiers avec umask 077 ; `/data/backups` passe en 0700, la base en 0600.
- Socket de contrôle : un dossier modifiable par d'autres (ex. `/tmp`) est refusé ; `leazone admin ...` sous un autre
  UID que le serveur est refusé (root autorisé). Si vous aviez réglé `LEAZONE_CONTROL_SOCKET=/tmp/...`, retirez ce
  réglage (défaut : `/data/run/leazone.sock`), sinon le healthcheck et les commandes `leazone admin` ne marchent plus.
- IP virtuelle : une `LEAZONE_VIP` égale à une adresse principale de l'hôte n'est plus ajoutée ni retirée.
- Import Technitium : appels en POST (identifiants hors de l'URL).

**Publication et vérification de l'image**
- Une release ne part plus que de `main` (tag `vX.Y.Z` sur un commit de `main`), après les tests, via
  l'environnement GitHub `release`.
- La commande `cosign verify` documentée n'accepte plus que `release.yml` lancé depuis `main` ou un tag `vX.Y.Z`.
- Images de base épinglées par digest ; la page Cluster n'ouvre plus de confirmation depuis un lien `?confirm=`.

### DNS et DNSSEC
- Validation DNSSEC : une réponse modifiée avec un faux signataire (`SignerName`) était acceptée comme non signée ;
  elle est maintenant rejetée (SERVFAIL). Même chose pour un faux NXDOMAIN.
- Jokers DNSSEC : le contrôle se fait sur la signature réellement vérifiée (plus de preuve d'absence sautée).
- Absence de DS acceptée comme « non signée » seulement pour une vraie délégation.
- Anti-amplification : ANY minimal (RFC 8482), taille UDP plafonnée, limitation de débit des réponses.
- Plafonds de requêtes récursives et de connexions TCP ; statistiques en coût constant.
- Import de zones : `$INCLUDE` n'est jamais suivi, même dans l'analyse ligne par ligne.

### DHCP
- Relais : un client ne peut plus obtenir un bail dans un autre VLAN en forgeant `giaddr` ou l'option 118.
- Inondation bornée : 64 requêtes traitées à la fois, limites par MAC et par interface, 16 ping-checks au plus,
  écritures en base groupées hors du verrou, pas de rechargement DNS si rien ne change.
- DNS automatique : noms sensibles refusés (`wpad`, `isatap`, `localhost`).

### Haute disponibilité
- Le témoin ne peut plus agir comme un nœud : clé et autorité séparées, rôle vérifié dans les certificats, identité
  du nœud liée à son certificat, passage de rôle (handoff) validé par le témoin.
- Clé de cluster dérivée par Argon2id (attaque hors ligne beaucoup plus coûteuse) ; nouvelles commandes
  `leazone cluster gen-key` et `leazone cluster witness-key`.

### Connexion, API et audit
- Un échec de connexion ne peut plus remplir le disque : nom d'utilisateur borné, champs d'audit tronqués, refus
  répétés regroupés, conservation réglable.
- Plus de saturation mémoire par les connexions (calculs Argon2 limités).
- Origine des passkeys prise dans la configuration, pas dans l'en-tête `Host`.
- Session renouvelée à la fin de la connexion ; défis passkey anonymes avec un quota séparé.
- Chaîne d'audit signée par HMAC et ancrée dans les journaux.
- En-tête HSTS avec un certificat importé en accès direct.
- Nouvelle métrique `leazone_dns_rate_limited_total` ; la restauration liste les comptes touchés dans l'audit.

### Sauvegarde, stockage et système
- Restauration : les accès retirés depuis la sauvegarde ne reviennent plus.
- Base SQLite et copies créées privées dès le départ ; socket de contrôle authentifié des deux côtés (UID du pair).
- Identifiants Technitium envoyés en POST ; l'adresse de l'hôte n'est jamais retirée par la gestion de l'IP virtuelle.

### Publication (CI)
- `release.yml` : plus d'injection par l'entrée `version`, publication depuis `main` seulement, tests avant
  publication, environnement d'approbation.
- Actions GitHub épinglées par SHA, Dependabot, scan des vulnérabilités (`govulncheck`, `npm audit`).
- Go 1.26.11 exigé (la CI testait avec Go 1.26.0, qui a des failles connues dans la bibliothèque standard).
- `.dockerignore` : secrets locaux (`.env`, `*.pem`, `*.key`, `compose/secrets`) exclus du contexte de build.
- Documentation nginx : écouter l'interface sur `127.0.0.1:8443` derrière un proxy.

## 1.0.2

Version de correction de l'interface web : une soixantaine de bugs et défauts trouvés par une revue de l'interface,
vérifiés dans un navigateur (ordinateur et mobile, thèmes clair et sombre).

### À savoir avant la mise à jour
- La déconnexion après inactivité s'applique vraiment : un onglet ouvert qui se rafraîchit tout seul ne garde plus
  la session ouverte. Les requêtes avec l'en-tête `X-Leazone-Background: 1` ne comptent pas comme une activité.
- API : `/me` renvoie `totpAllowed` ; le tableau de bord renvoie `alertThreshold` et `alert` pour chaque étendue ;
  la source `blocked` est documentée pour le test de résolution.

### Connexion et compte
- Les codes de secours ne disparaissent plus pendant le premier enrôlement MFA.
- Une origine refusée (proxy mal réglé) affiche la vraie cause au lieu de « Session expirée ».
- Le cache est vidé quand un autre utilisateur se connecte dans le même onglet.
- Un code TOTP collé avec un espace est accepté ; le TOTP est présélectionné quand les passkeys sont impossibles.
- Jetons d'API et mots de passe temporaires : la fenêtre ne se ferme qu'avec « J'ai copié ».
- La reconfirmation d'identité ne propose plus le TOTP si la politique l'interdit.
- Les erreurs de chargement s'affichent au lieu de faux états vides ; les anciennes erreurs ne reviennent plus.

### DHCP
- Modifier une réservation garde à la fois la MAC et l'identifiant client.
- Formulaire d'étendue validé comme le serveur : options gérées par Leazone, adresses réseau et broadcast,
  préfixe, exclusions, durée de bail, passerelle dans la plage, DNS automatique sans domaine.
- Aperçu des zones inverses correct pour les préfixes non alignés (/20, /23).
- Désactiver une étendue demande confirmation ; le numéro d'un VLAN est verrouillé au renommage.
- Pas de « Convertir en réservation » sur les lignes sans MAC ; liens Ctrl+K vers les baux suivis sur la page.
- Bandeau « DHCP n'écoute pas » seulement quand une étendue est active.

### DNS, blocage et journaux
- La table des enregistrements ne déborde plus avec un nom long.
- Test de résolution : source « Bloqué » et recherche inverse IPv6.
- Validation IPv6 stricte ; TTL et SOA bornés comme le serveur.
- « Bloquer ce domaine » demande confirmation et refuse un nom à un seul label.
- Audit : tous les types d'action dans le filtre, avec des libellés en français.
- Tableau de bord : liens des tops sur 24 h, données périmées signalées, mêmes seuils d'usage DHCP partout.
- Taille des journaux en Mio, comme la limite appliquée par le serveur.

### Interface
- Contraste du orange et du vert corrigé en thème clair, badge TOTP lisible en thème sombre.
- Mobile : onglets à la ligne, colonnes secondaires masquées, filtres et messages vides non coupés.
- Accessibilité : un seul `<main>`, erreurs reliées aux champs, libellés et en-têtes d'actions.
- Réglages : validation en français, boutons actifs seulement après une modification.
- Cluster interrogé seulement si la haute disponibilité est configurée.

## 1.0.1

Version de correction : plus de 40 bugs trouvés par une revue du code, chacun avec un test de régression.

### À savoir avant la mise à jour
- Une restauration ferme toutes les sessions (il faut se reconnecter).
- Le socket de contrôle passe de `/tmp/leazone.sock` à `<data_dir>/run/leazone.sock`.
- Ajouter une passkey ou un TOTP, ou créer un jeton d'API, demande une revérification quand le compte a déjà un
  facteur. Changer de mot de passe ou réinitialiser la MFA révoque les jetons d'API.
- DHCP : un client ne garde qu'un bail par étendue.

### DHCP
- Une libération de bail avec une adresse IPv6 bloquait tout le moteur DHCP.
- Un renouvellement est refusé si l'adresse a été réservée pour un autre client, exclue ou sortie de la plage.
- Choix de l'étendue fiable avec un relais ; en actif/passif, le nœud passif ne répond plus.
- DECLINE accepté seulement du client qui a le bail ; un bail libéré depuis l'interface reçoit un NAK.
- La fin d'un ancien bail n'efface plus l'enregistrement DNS du nouveau.
- Horloge des baux monotone entre les deux nœuds ; contrôle des réservations quand une étendue change.
- Fuite mémoire et boucle à 100 % CPU (suivi des interfaces) corrigées.

### DNS
- Le cache de validation DNSSEC pouvait marquer « sûre » une réponse différente.
- Validation des jokers et des preuves NSEC/NSEC3 renforcée (RFC 6840).
- Bit CD et types inconnus pris en compte dans la clé du cache.
- Sous-zones déléguées et CNAME vers l'extérieur : passage par les redirecteurs, le blocage et la validation.
- Blocage : la liste noire manuelle passe avant les exceptions des listes abonnées.
- Pagination des journaux DNS avec un filtre réseau ; délai de retrait des anciennes clés ZSK.

### Haute disponibilité
- L'IP virtuelle restait sur l'hôte après un crash du conteneur.
- Le témoin compare aussi le mandat (epoch) : plus d'élection d'un nœud à qui il manque des changements validés.
- Un nœud coupé de son pair n'attribue plus de nouvelles adresses (plus d'IP en double).
- Baux conservés pendant une panne du pair, échange complet retenté jusqu'à réussite.
- Écritures en cours terminées avant un changement de rôle ; marge du bail du témoin élargie.
- Répartition DHCP correcte après la réinstallation d'un nœud.
- `migrate down` ne casse plus la base ; URL de pair avec « / » final acceptée ; erreur claire sans clé de cluster.

### Sécurité et exploitation
- Sauvegarde/restauration depuis l'interface web : erreur 500 corrigée.
- Un certificat expiré n'empêche plus le démarrage ; le certificat auto-signé se renouvelle en fonctionnement.
- Limite d'essais du second facteur séparée du mot de passe ; adresses IPv6 regroupées par /64.
- Changement de rôle ou de politique MFA : les sessions concernées sont révoquées.
- Restauration : jetons révoqués et codes de secours utilisés ne reviennent plus ; paramètres de chiffrement
  bornés ; refus d'une sauvegarde sans admin actif.
- Audit écrit même si le navigateur se déconnecte ; dernier admin protégé contre deux désactivations simultanées.

## 1.0.0

Première version publiée : `ghcr.io/prohand/leazone:1.0.0` (amd64 et arm64, SBOM, signée avec cosign).

### DNS
- Zones locales (A, AAAA, CNAME, MX, TXT, SRV, PTR, NS, jokers), import/export au format BIND.
- Redirecteurs UDP, TCP, DoT et DoH, avec bascule et redirecteurs par domaine.
- Cache, récursion limitée aux réseaux autorisés.
- Écoute seulement sur les IP des interfaces choisies (jamais `0.0.0.0`), interfaces ajoutées à chaud.

### DHCP
- Plusieurs VLAN en direct ou par relais (option 82, liens 82.5/118), isolation stricte par réseau.
- Réservations, options, ping avant attribution, enregistrement DNS automatique et zones inverses.
- Vue par VLAN, baux en temps réel.

### Haute disponibilité
- Deux nœuds + témoin (conteneur ou IP à pinger), bascule en quelques secondes, IP virtuelle (ARP gratuit).
- Configuration répliquée (secondaire en lecture seule), baux partagés, répartition 50/50 (RFC 3074) ou actif/passif.
- Retour du primaire d'origine, détection des écarts et des conflits, mise à jour sans coupure.

### Modules (désactivés par défaut)
- Blocage des publicités : listes par URL (hosts, domaines, AdBlock), listes noire et blanche, règles par
  interface/VLAN/réseau, pause, statistiques.
- DNSSEC : signature des zones (ECDSA P-256 ou Ed25519, NSEC ou NSEC3), changement automatique de ZSK,
  changement de KSK guidé, DS à copier ; validation des réponses des redirecteurs.

### Exploitation
- Tableau de bord en direct, journaux des requêtes DNS et des événements DHCP, audit.
- Métriques Prometheus (`/metrics`, jeton d'API), `/health`.
- Sauvegarde/restauration en un fichier YAML chiffré par mot de passe, sauvegarde quotidienne automatique.
- Import depuis Technitium.

### Sécurité
- Passkeys, TOTP, codes de secours, MFA imposé aux admins, rôles, jetons d'API, revérification pour les actions
  sensibles, blocage après échecs, audit chaîné.
- Conteneur non-root (UID 1000), système de fichiers en lecture seule, seules les capabilities utiles,
  secrets uniquement par fichier.
