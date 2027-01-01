# Leazone

Serveur **DNS + DHCP** léger, avec haute disponibilité, interface web moderne, conçu pour Docker.

Fonctions :

- **DNS** : zones locales, redirecteurs UDP/TCP/DoT/DoH avec bascule, cache, écoute par interface (jamais sur `0.0.0.0`),
  mises à jour dynamiques signées TSIG (RFC 2136) pour cert-manager, external-dns, acme.sh.
- **DHCP multi-VLAN** : direct ou par relais, isolation stricte par réseau, option 82, réservations (import/export
  CSV), DNS automatique, démarrage réseau PXE (BIOS/UEFI), classes de clients, « clients connus seulement ».
- **Haute disponibilité** : 2 nœuds + témoin, bascule automatique en quelques secondes, IP virtuelle.
- **Modules** : blocage des publicités, DNSSEC (signature et validation).
- **Exploitation** : tableau de bord en direct, journaux des requêtes DNS et du DHCP, métriques Prometheus,
  alertes (webhook, ntfy, e-mail, syslog), sauvegarde/restauration en un fichier, import depuis Technitium.
- **Sécurité** : passkeys, TOTP, rôles, jetons d'API, audit ; conteneur non-root en lecture seule ; image signée.

Le plan et les choix techniques sont dans [docs/PLAN.md](docs/PLAN.md).

---

## Installation (2 commandes)

Prérequis : un hôte Linux avec Docker et le plugin compose.

```bash
git clone https://github.com/prohand/leazone.git && cd leazone
```

```bash
docker compose -f compose/single.yml up -d
```

Puis :

1. Récupérez le **code d'installation** dans les journaux :
   ```bash
   docker logs leazone
   ```
   (ou `docker exec leazone /leazone admin setup-code`). Un nouveau code est donné à chaque démarrage, tant que le
   compte administrateur n'existe pas.
2. Ouvrez `https://<ip-ou-nom-de-l-hôte>:8443` : la page de premier démarrage demande ce code, puis le nom et le
   **mot de passe du compte administrateur** (au moins 12 caractères). Sans le code, personne d'autre ne peut créer ce
   compte, même s'il joint le port 8443 avant vous.
3. Leazone **impose ensuite le MFA** (passkey ou TOTP) et donne 10 codes de secours. Gardez-les.
4. Tout le reste se règle dans l'interface : *Paramètres > Général* (adresse publique, reverse proxy, port de
   l'interface, journaux), *Paramètres > Sauvegarde*, *Cluster* (haute disponibilité), *Interfaces*, etc.

Par défaut, le port 8443 répond sur toutes les interfaces de l'hôte (VLAN clients compris) : pour le restreindre,
voir « Derrière nginx ».

> Le compose utilise l'image publiée (`ghcr.io/prohand/leazone`, amd64 et arm64). Vérifier sa signature : voir
> « Mises à jour ». Pour construire l'image sur place, ajoutez le fichier `compose/single.build.yml`
> (`compose/witness.build.yml` pour le témoin) :
> `docker compose -f compose/single.yml -f compose/single.build.yml up -d --build`. Il est à part exprès : un
> service avec `build:` est vu comme une image locale par les outils de mise à jour (Arcane…), qui ne signalent
> alors plus les nouvelles versions.
> Réglages facultatifs du compose (image, utilisateur, fuseau horaire) : copiez `compose/.env.example` en `compose/.env`.

### Ce que fait le fichier compose

| Réglage | Pourquoi |
|---|---|
| `network_mode: host` | Obligatoire pour le DHCP : le conteneur doit recevoir les broadcasts de chaque interface et VLAN de l'hôte |
| `user: 1000:1000` | Leazone ne tourne jamais en root |
| `read_only: true` + tmpfs `/tmp` | Rien n'est écrit hors de `/data`, `/logs` et `/tmp` |
| `cap_drop: ALL` + `NET_BIND_SERVICE`, `NET_RAW` | Seules les capabilities utiles (ports 53/67, sockets DHCP). `NET_ADMIN` seulement pour l'IP virtuelle (HA) |
| `no-new-privileges: true` | Aucune élévation de privilèges possible |
| aucun secret, presque aucune variable | Le mot de passe admin se choisit au premier démarrage ; les réglages sont dans l'interface (base chiffrée pour les secrets) |

### Mode macvlan (alternative à `network_mode: host`)

Le conteneur a sa propre IP sur le réseau (comme une machine à part). Utile si l'hôte a déjà un DNS sur le port 53.

```yaml
services:
  leazone:
    networks:
      lan:
        ipv4_address: 192.168.1.53
networks:
  lan:
    driver: macvlan
    driver_opts:
      parent: eno1        # ou eno1.20 pour un VLAN
    ipam:
      config:
        - subnet: 192.168.1.0/24
          gateway: 192.168.1.1
```

Limites :

- **Un seul réseau par interface macvlan** : pour plusieurs VLAN en direct, ajoutez un réseau macvlan par VLAN
  (`parent: eno1.20`, `eno1.30`…), ou servez les VLAN par **relais DHCP** (recommandé dans ce mode).
- **L'hôte ne joint pas le conteneur** (règle du noyau Linux pour macvlan) : l'hôte lui-même ne peut pas utiliser
  ce DNS, sauf avec une interface macvlan supplémentaire côté hôte.
- L'IP virtuelle de la HA n'est pas gérée dans ce mode : utilisez `network_mode: host` pour la HA.

### Volumes

| Dossier | Contenu |
|---|---|
| `/config` | `leazone.yaml` (optionnel) |
| `/data` | base SQLite, clé maître (`keys/`), certificats (`tls/`), listes de blocage, journaux des requêtes (`logs.db`), sauvegardes (`backups/`) |
| `/logs` | `leazone.log` (JSON, rotation 20 Mo × 5). Les journaux vont aussi dans `docker logs` |

**Sauvegarde du volume `/data`** (nœud arrêté ou non, la base est en mode WAL) :

```bash
docker run --rm -v leazone_leazone-data:/data:ro -v "$PWD":/backup alpine \
  sh -c 'umask 077; rm -f /backup/leazone-data.tgz; tar czf /backup/leazone-data.tgz -C /data .'
```

Gardez cette archive en lieu sûr : elle contient la clé maître qui déchiffre les secrets.

---

## Derrière nginx (HTTPS + passkeys)

Les passkeys exigent **un nom de domaine** et **un certificat de confiance**. Le plus simple : nginx porte
le certificat de votre PKI et renvoie vers Leazone.

1. Dans *Paramètres > Général* :
   - **Adresse publique** : `https://leazone.mondomaine.lan` ;
   - **Reverse proxies de confiance** : `127.0.0.1` (IP de nginx, ici sur le même hôte) ;
   - **Port de l'interface web** (carte « Ce serveur ») : `127.0.0.1:8443`, pour que seul nginx joigne Leazone. Leazone
     redémarre ; l'interface répond ensuite à travers nginx.

   Par défaut (`8443`), Leazone écoute sur **toutes** les interfaces de l'hôte (`network_mode: host`), VLAN clients
   compris. Avec `127.0.0.1:8443`, l'interface n'est plus joignable qu'à travers nginx. Limitez aussi qui peut
   l'ouvrir : *Paramètres > Sécurité > Réseaux autorisés pour l'interface* (ex : le réseau d'administration).
   Prometheus passe alors aussi par nginx (`https://leazone.mondomaine.lan/metrics`).
2. Configuration nginx :
   ```nginx
   server {
       listen 443 ssl;
       http2 on;
       server_name leazone.mondomaine.lan;

       ssl_certificate     /etc/nginx/tls/leazone.crt;
       ssl_certificate_key /etc/nginx/tls/leazone.key;
       add_header Strict-Transport-Security "max-age=31536000" always;

       location / {
           proxy_pass https://127.0.0.1:8443;
           proxy_ssl_server_name on;
           # Optionnel : épingler le certificat de Leazone (Paramètres > HTTPS > empreinte)
           # proxy_ssl_trusted_certificate /etc/nginx/tls/leazone-backend.pem;
           # proxy_ssl_verify on;

           proxy_set_header Host              $host;
           proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
           proxy_set_header X-Forwarded-Proto https;
           proxy_set_header X-Forwarded-Host  $host;

           # Événements temps réel (SSE)
           proxy_buffering    off;
           proxy_read_timeout 1h;
       }
   }
   ```
3. Rechargez nginx (`nginx -s reload`) et ouvrez `https://leazone.mondomaine.lan`.

Indiquez l'**adresse** du proxy, pas tout un réseau : chaque machine de cette liste peut écrire l'adresse qu'elle veut dans les
journaux et échapper aux limites par adresse.

Pourquoi la liste des proxies de confiance : Leazone n'accepte `X-Forwarded-For` **que** de ces adresses. Il connaît ainsi la
vraie IP du client (blocage après échecs, audit, liste d'IP autorisées) sans qu'un client puisse mentir sur son IP.
Une liste qui vous fermerait l'interface (votre adresse ne serait plus dans les réseaux autorisés) est refusée.

**Sans nginx** : importez votre certificat dans *Paramètres > HTTPS*, ou déposez `cert.pem` + `key.pem`
dans `/data/tls/` puis redémarrez. Le certificat auto-signé créé au premier démarrage ne sert qu'à l'installation.
Avec un certificat importé, Leazone envoie l'en-tête HSTS (1 an) : le navigateur n'acceptera plus de certificat
non valide pour ce nom.

### Certificat Let's Encrypt (sans nginx)

Leazone peut obtenir lui-même un certificat Let's Encrypt, avec le **défi DNS** (même méthode que mirador-stack) :
il pose un enregistrement TXT `_acme-challenge` chez votre fournisseur DNS par son API. Le serveur **n'a pas besoin
d'être joignable depuis Internet** : il suffit d'un nom dans une zone publique et d'un accès HTTPS sortant.

1. *Paramètres > HTTPS > Let's Encrypt* : fournisseur DNS (deSEC, Cloudflare, OVHcloud, Gandi, Infomaniak ou CSC),
   zone (ex. `exemple.fr`), noms du certificat (ex. `dhcpdns01.exemple.fr`, un par ligne, `*.exemple.fr` accepté)
   et identifiants de l'API, limités au plus juste :
   - deSEC : jeton avec une règle sur `_acme-challenge.<nom>` ;
   - Cloudflare : jeton « Zone › DNS › Modifier » sur cette zone seulement ;
   - OVHcloud : clés créées sur la page `createToken` de l'API, droits GET/POST/DELETE sur `/domain/zone/<zone>/*` ;
   - Gandi : jeton d'accès personnel limité au domaine ;
   - Infomaniak : jeton `domain:read` et `dns:write` ;
   - CSC (Domain Manager) : clé d'API et jeton Bearer, sans approbation manuelle (publication lente : comptez jusqu'à 1 h par
     nom, 6 h au plus par demande).
2. Premier essai conseillé avec l'annuaire *staging* (certificat de test, non reconnu), puis *Let's Encrypt*.
3. *Obtenir le certificat* : l'avancement s'affiche étape par étape (1 à 5 minutes, plus avec CSC). Rechargez ensuite la page.

Les secrets sont stockés chiffrés et ne sont jamais réaffichés. Le certificat est **renouvelé automatiquement**
30 jours avant l'échéance, ou au dernier tiers de sa durée s'il est court (nouvel essai toutes les 6 h en cas d'échec,
plus tôt s'il est court, visible dans le journal d'audit). Leazone
vérifie lui-même la publication DNS auprès des serveurs de la zone (port 53 sortant) ; sans cet accès, il attend un
délai fixe. En HA, seul le primaire fait la demande, et le certificat est copié sur l'autre nœud : mettez les deux
nœuds à jour avant de l'utiliser. Un certificat déposé dans `/data/tls/` reste prioritaire.

**En HA** : gardez le même nom (et donc les mêmes passkeys) après une bascule. Deux choix :

- nginx vers l'IP virtuelle : laissez le port `8443` (l'IP virtuelle change d'hôte, Leazone doit écouter partout)
  et réglez la liste *Réseaux autorisés pour l'interface* (IP de nginx, réseau d'administration) ;
- ou chaque nœud n'écoute que sur son IP de gestion (*Paramètres > Général > Ce serveur*, sur chaque nœud :
  `192.168.1.2:8443` puis `192.168.1.3:8443`), et nginx envoie au nœud 1, puis au nœud 2 s'il ne répond pas :
  ```nginx
  upstream leazone {
      server 192.168.1.2:8443;
      server 192.168.1.3:8443 backup;
  }
  # puis, dans location / : proxy_pass https://leazone;
  ```
  Proxies de confiance : l'IP de nginx (les deux IP de gestion si nginx tourne sur les nœuds eux-mêmes).

---

## DNS

### 1. Choisir où Leazone écoute

*Interfaces* liste les interfaces de l'hôte (physiques, VLAN 802.1Q, bonds, bridges) avec leurs IP.
Activez **DNS** sur les interfaces voulues : Leazone écoute en UDP et TCP sur **leurs IP seulement**
(jamais sur `0.0.0.0`). Une IP ou une interface ajoutée sur l'hôte est prise en compte sans redémarrer.

Les VLAN se créent **sur l'hôte** (netplan, systemd-networkd), pas dans Leazone. Exemple netplan :

```yaml
network:
  version: 2
  ethernets:
    eno1: {}
  vlans:
    eno1.20:
      id: 20
      link: eno1
      addresses: [192.168.20.2/24]
```

Pour écouter sur une IP hors interface (ex : `127.0.0.1`), utilisez *Paramètres > DNS > adresses d'écoute supplémentaires*
(`0.0.0.0` et `::` y sont refusés ; une ancienne configuration qui les contient est ignorée avec un avertissement).

**IPv6** : Leazone écoute sur **toutes** les IP des interfaces activées, y compris une IPv6 **globale** (joignable
depuis Internet si votre routeur ne filtre pas). Sur une interface qui a une IPv6 globale, filtrez le port 53 avec le
pare-feu de l'hôte (ou du routeur) pour ne l'ouvrir qu'au réseau local.

**DNS chiffré pour vos appareils** (*Paramètres > DNS*, désactivé au départ) :
- **DoT** : port TCP **853**, sur les mêmes adresses que le DNS. Pour le « DNS privé » d'Android, indiquez le nom du serveur.
- **DoH** : `https://<nom du serveur>/dns-query` (avec le port de l'interface, s'il n'est pas 443), pour les navigateurs. La liste
  d'adresses autorisées de l'interface ne s'y applique pas.
- Réservé aux *réseaux autorisés*. Le certificat est celui de l'interface : les appareils doivent le reconnaître (Let's Encrypt ou
  votre propre autorité). Avec le certificat auto-signé, ils refusent la connexion.
- Ouvrez le port 853 dans le pare-feu de l'hôte si besoin, seulement pour le réseau local. En HA, utilisez un nom qui mène à l'IP
  virtuelle.
- Derrière un reverse proxy, DoH voit la vraie adresse du client seulement si le proxy est déclaré dans *Reverse proxies de
  confiance*.

Protections contre les abus (sans réglage) :
- réponses UDP limitées à 1232 octets (au-delà : réponse tronquée, le client repasse en TCP) ;
- une requête `ANY` d'un client hors des *réseaux autorisés* ne reçoit qu'un seul type d'enregistrement (RFC 8482) ;
- limitation du débit de réponses pour les clients hors des *réseaux autorisés* : 20 réponses/s par réseau /24
  (IPv4) ou /56 (IPv6), au-delà une réponse sur deux est tronquée et les autres ignorées. Le réseau local n'est
  jamais limité ;
- au plus 1000 requêtes récursives en cours (100 par client, 500 par réseau IPv6 /64), au-delà SERVFAIL ; les 250
  dernières places sont réservées aux clients qui ont moins de 10 requêtes en attente ;
- l'outil de recherche DNS de l'interface a ses 20 places à lui, 4 au plus par utilisateur (jetons compris), au-delà
  réponse 429 ;
- au plus 512 connexions TCP pour les *réseaux autorisés* et 256 pour les autres clients (32 par adresse) ; quand toutes
  sont prises, une nouvelle connexion remplace la plus longtemps inactive ;
- une requête sans le bit RD (récursion demandée) ne reçoit que les noms des zones locales, sinon REFUSED.

### 2. Zones

- **Zone directe** : `maison.lan` → enregistrements A, AAAA, CNAME, MX, TXT, SRV, PTR, NS, CAA, HTTPS, SVCB,
  TLSA, SSHFP, NAPTR, URI, DNAME. Le SOA est géré par la zone (numéro de série mis à jour tout seul). Sans enregistrement NS au nom de la zone (`@`), Leazone donne le *Serveur principal*
  du SOA ; vos propres NS le remplacent. Un TXT garde ses chaînes telles quelles (*Plusieurs chaînes séparées* dans le
  formulaire, `"a=1" "b=2"` dans un fichier) ; un texte simple est découpé tous les 255 octets. Pendant une mise à jour en HA,
  le nœud encore en 1.9.4 ou avant donne ces chaînes réunies en une seule. Un NS est refusé sur un
  nom qui commence par `*`. Un fichier exporté ne contient que vos enregistrements.
- **DNAME** : redirige tous les noms *en dessous* du sien (`x.ancien.lan` → `x.nouveau.lan`), pas le nom lui-même. Un
  enregistrement en dessous ne répondrait jamais : il est refusé, et un nom écrit par le DHCP y est caché. Pendant une mise
  à jour en HA, un nœud en 1.12.0 ou avant ne donne pas les types TLSA, SSHFP, NAPTR, URI et DNAME : mettez les deux nœuds
  à jour avant d'en créer.
- **Zone inverse** : tapez simplement le réseau, ex. `192.168.20.0/24` → `20.168.192.in-addr.arpa`.
  Pour une partie de /24 (RFC 2317), tapez le nom entier, ex. `0/26.2.0.192.in-addr.arpa` ; dans la zone du /24, un NS sur
  `0/26` et un CNAME par adresse (`1` → `1.0/26`).
- Import / export au format BIND (fichier `.zone`), pratique pour migrer. Les noms créés par le DHCP ne sont pas exportés.
- Les zones locales répondent à **tous** les clients ; la récursion (noms externes) est limitée aux
  *réseaux autorisés* (par défaut : réseaux privés RFC 1918, loopback, ULA IPv6, lien-local IPv6). Le CGNAT
  (`100.64.0.0/10`) n'y est plus par défaut : ajoutez-le si vos clients sont derrière un CGNAT à vous.

### Réponses différentes selon le réseau (vues)

Un même nom peut répondre `192.168.1.10` au LAN et `10.8.0.10` au VPN :

1. *Paramètres > DNS > Vues* : **Créer une vue** (`VPN`, réseau `10.8.0.0/24`).
2. Dans la zone, ajouter `nas A 192.168.1.10` (*Tous les réseaux*), puis `nas A 10.8.0.10` avec *Clients concernés : Vue VPN*.

- Un client appartient à une seule vue : celle du réseau **le plus précis** qui contient son adresse (celle vue par Leazone :
  derrière un NAT, c'est l'adresse du NAT). Un réseau ne peut être que dans une vue.
- Types concernés : A, AAAA et CNAME. Dès qu'un nom a un enregistrement dans la vue du client, ses A, AAAA et CNAME normaux
  ne lui sont plus donnés ; les autres types (MX, TXT…) restent communs.
- Un nom qui n'existe que dans une vue est **absent** pour les autres clients (NXDOMAIN, ou le `*` de la zone).
- Zones signées : chaque vue est signée à part, réponses et preuves d'absence restent valides.
- Le DHCP et les mises à jour dynamiques (RFC 2136) ne touchent que les enregistrements normaux.
- Export : les enregistrements d'une vue sont des commentaires (`;@vue "VPN" …`), ignorés par un autre serveur et relus par
  Leazone si la vue existe. *Remplacer* garde les enregistrements des vues si le fichier n'en contient pas.
- Test DNS : champ **Vu depuis l'IP** pour voir la réponse d'un client donné.

### Zones secondaires et transferts de zone (AXFR, IXFR)

**Copier la zone d'un autre serveur DNS** : *DNS > Zones > Zone secondaire*, avec le nom de la zone et l'adresse du serveur
primaire (5 au plus, essayés dans l'ordre). Leazone répond alors pour cette zone, en lecture seule.

- La copie est refaite selon le SOA du primaire (refresh, retry), dès qu'il envoie un NOTIFY, ou avec le bouton **Rafraîchir**.
  Un NOTIFY n'est écouté que s'il vient de l'adresse d'un des primaires.
- La première copie prend la zone entière (AXFR, en TCP). Ensuite, Leazone demande les seules différences (IXFR). Si le
  primaire ne sait pas les donner, ou si elles ne correspondent pas exactement à la copie, la zone est recopiée en entier. Le
  bouton **Rafraîchir** la recopie toujours en entier. Limites : 32 Mio, 100 000 enregistrements, 2 minutes. La nouvelle copie
  remplace l'ancienne d'un coup, ou pas du tout.
- Elle est gardée au redémarrage. Si aucun primaire ne répond, elle reste servie jusqu'à l'expiration du SOA ; ensuite les noms
  de la zone répondent SERVFAIL.
- Zone signée (DNSSEC) : elle est servie avec les signatures du primaire.
- En HA, chaque nœud fait sa propre copie : le primaire doit autoriser **les deux adresses** et prévenir les deux nœuds.

**Laisser un autre serveur copier une zone de Leazone** : dans la zone, bouton **Transferts**. Par défaut, personne ne peut
le faire (REFUSED).

- On autorise des adresses ou réseaux, des clés TSIG, ou les deux ; dans ce dernier cas, les deux sont exigés.
- *Serveurs à prévenir* : ils reçoivent un NOTIFY quand la zone change, au plus un toutes les 5 secondes par zone : les
  changements rapprochés sont annoncés ensemble. En HA, seul le nœud primaire l'envoie.
- Ce qui est copié : les enregistrements normaux, **y compris ceux du DHCP**. Ceux réservés à une vue ne le sont jamais.
  Une zone signée est copiée avec ses signatures (DNSSEC en ligne, clés publiques comprises, jamais les clés privées).
- Une demande IXFR reçoit les seules différences si Leazone sait exactement ce que l'autre serveur possède : ce nœud lui a
  lui-même envoyé cette version (les 4 dernières de chaque zone, en mémoire). Sinon elle reçoit la zone entière : première
  copie, redémarrage de Leazone, bascule vers l'autre nœud. Une zone secondaire ne peut pas être recopiée à partir de Leazone.
- Le numéro de série change au plus une fois par minute pour les changements du DHCP.
- 8 copies en même temps au plus, 2 par client ; les suivantes attendent leur tour (10 secondes et 16 par client au plus).
  Un client peut copier 10 fois de suite la même zone, puis une fois toutes les 2 secondes, et environ un million
  d'enregistrements de suite, toutes zones comprises, puis 20 000 par seconde. Au-delà : REFUSED, et une ligne
  `DNS transfer refused: too many transfers` dans le journal de Leazone.

**Clés TSIG** : dans *Paramètres > DNS > Clés TSIG*, choisir l'usage **Transferts de zone**. Une telle clé ne peut rien modifier,
et une clé de mises à jour dynamiques ne permet jamais de copier une zone. Si la clé existe déjà sur l'autre serveur, collez
son secret.

### Mises à jour dynamiques (RFC 2136)

Pour qu'un outil gère lui-même des enregistrements (cert-manager ou acme.sh pour le défi DNS-01, external-dns) :

1. *Paramètres > DNS > Clés TSIG* : **Créer une clé** (hmac-sha256 ou hmac-sha512), choisir les zones permises et,
   si besoin, les noms (`_acme-challenge.*`) et les types (`TXT`). Le secret n'est affiché **qu'une fois**.
2. L'outil envoie ses mises à jour au port 53 de Leazone, signées avec cette clé. Exemple :

```bash
nsupdate -y hmac-sha256:acme:SECRET <<'END'
server 192.168.1.2
zone maison.lan
update add _acme-challenge.www.maison.lan 60 TXT "jeton"
send
END
```

- Une mise à jour sans signature, avec une mauvaise clé, une heure décalée de plus de 5 min ou rejouée est refusée. Les
  signatures déjà utilisées sont gardées dans la base et envoyées à l'autre nœud avant que la mise à jour soit appliquée.
  Celles signées avant le démarrage de Leazone, ou avant que ce nœud devienne primaire, le sont aussi : si l'horloge du
  client retarde, ses mises à jour sont refusées pendant ce retard (5 min au plus) après un redémarrage.
- Seuls les enregistrements ajoutés à la main peuvent changer ; jamais ceux du DHCP, ni le SOA ou les NS de la zone.
- Une clé limitée à des noms ne peut pas ajouter d'enregistrement **NS** (qui déléguerait tous les noms en dessous), sauf si
  le type NS est coché dans la clé.
- Un nom garde au plus 500 enregistrements, une zone 100 000 (aussi à la main, par l'API et à l'import).
- En HA, seul le primaire accepte les mises à jour (le secondaire répond REFUSED).
- Variante par l'API : un **jeton d'API limité à des zones** (*Mon compte > Jetons*) ne peut lire et modifier que
  les enregistrements de ces zones. Pour un certificat Let's Encrypt, ajoutez *Noms modifiables* `_acme-challenge*` et
  *Types modifiables* `TXT` : il ne peut alors rien changer d'autre (ni importer une zone).

### 3. Redirecteurs

- **Globaux** : utilisés pour tout nom qui n'est pas dans une zone locale.
- **Conditionnels** : pour un domaine précis (ex : `corp.local` → le DNS de l'Active Directory). Leurs réponses ne
  sont pas validées par DNSSEC (un domaine interne n'a pas de chaîne de confiance publique).
- Une **zone locale passe avant** un redirecteur conditionnel. Pour envoyer `ad.maison.lan` à un autre serveur alors que
  `maison.lan` est une zone locale, ajoutez dans cette zone un enregistrement NS au nom `ad` (valeur : le nom de l'autre
  serveur). L'interface avertit quand un redirecteur n'est pas utilisé.
- Protocoles : UDP, TCP, **DoT** (DNS over TLS, port 853), **DoH** (DNS over HTTPS).
- Ordre = priorité. Si un redirecteur ne répond pas, Leazone passe au suivant et le met de côté quelques secondes.
- Ou *Paramètres > DNS > Ordre des redirecteurs globaux* : **Le plus rapide d'abord**. Leazone pose la même question à chacun
  toutes les 30 secondes et utilise celui qui a la meilleure moyenne. Chaque nœud mesure pour lui-même. À réserver à des
  redirecteurs équivalents : le choix ne dépend plus de la liste. Les redirecteurs conditionnels gardent leur ordre.
- Bouton **Tester** : vraie requête, avec la latence ou l'erreur en clair (certificat invalide, délai dépassé…).
- DoT/DoH : la vérification du certificat est active par défaut. Pour DoH, donnez l'**IP de démarrage**
  (Leazone ne peut pas résoudre le nom du serveur DoH avant d'avoir un redirecteur). Si l'URL contient déjà une IP,
  c'est elle qui est utilisée. Le certificat doit porter le nom de l'URL : s'il en porte un autre, écrivez-le dans
  *Nom TLS du serveur*.
- Une adresse IPv6 `fe80::…` ne marche qu'avec le nom de l'interface de Leazone vers ce serveur : `fe80::1%eth0`.
- Si l'URL DoH contient un compte ou un identifiant, seuls les comptes qui gèrent la configuration la voient en entier ;
  les autres comptes, les alertes et les journaux n'en montrent que le serveur.

Exemples :

| Fournisseur | Protocole | Adresse | Nom TLS / URL |
|---|---|---|---|
| Quad9 | DoT | 9.9.9.9 | dns.quad9.net |
| Cloudflare | DoH | 1.1.1.1 | https://cloudflare-dns.com/dns-query |
| Google | DoT | 8.8.8.8 | dns.google |

**Sans redirecteur : résolution récursive** (*Paramètres > DNS*, désactivée par défaut). Leazone interroge lui-même
les serveurs racine, puis ceux de chaque domaine, sans passer par un fournisseur (Quad9, Cloudflare…).

- Les redirecteurs **globaux** sont alors ignorés ; les **conditionnels** restent utilisés, aussi quand un alias (CNAME)
  public mène à leur domaine. De même, un alias vers une zone locale est suivi dans cette zone, selon la vue du client.
- Le serveur doit pouvoir sortir en **UDP et TCP 53** vers Internet (pare-feu, box).
- Requêtes en clair (pas de DoT/DoH vers les serveurs des domaines) : c'est le fonctionnement normal du DNS.
- Protections : identifiant, port source et casse des lettres du nom au hasard, seules les données de la zone du serveur
  interrogé sont gardées, limites de délégations, de CNAME et de requêtes par nom, 8 s maximum par résolution.
- Chaque serveur ne reçoit que la partie du nom dont il a besoin (RFC 9156) : la racine voit `com`, pas `www.exemple.com`.
- Fonctionne avec la validation DNSSEC (module DNSSEC). Une délégation dans une zone locale reste une simple
  référence (les serveurs racine ne la connaissent pas).
- *Vider le cache* (tout) oublie aussi les délégations apprises.
- Les noms privés (inverses des adresses privées, `.local`, `.internal`, `home.arpa`…) ne sortent pas : sans zone locale
  ni redirecteur conditionnel, Leazone répond qu'ils n'existent pas.
- Un nom sans domaine (`nas`, `imprimante`) n'est pas demandé non plus à la racine, sauf pour les types d'un domaine de
  premier niveau (NS, SOA, DS, DNSKEY…).
- Un domaine public délégué à un serveur de noms à une **adresse privée** n'est pas résolu (n'importe quel domaine pourrait
  sinon faire interroger votre réseau) : ajoutez un redirecteur conditionnel vers ce serveur.

**Refuser les adresses privées données par Internet** (*Paramètres > DNS*, désactivé par défaut). Une page web peut se servir
d'un nom d'Internet qui mène à une adresse de votre réseau pour parler à vos appareils. Avec ce réglage, Leazone retire ces
adresses (10.x, 172.16.x, 192.168.x, 127.x, 100.64.x, fd…, fe80…) des réponses des redirecteurs globaux et des serveurs racine.
Vos zones et les redirecteurs conditionnels ne sont pas concernés. Ajoutez aux **exceptions** les domaines qui en ont besoin :
`plex.direct`, ou votre domaine public s'il a des adresses internes. Un nom retiré est signalé dans les journaux du conteneur.

**DNS64** (*Paramètres > DNS*, désactivé par défaut) : pour un réseau d'appareils en IPv6 seul, derrière une passerelle NAT64
(souvent le routeur). Quand un nom n'a pas d'adresse IPv6, Leazone en donne une, faite avec son adresse IPv4 et le préfixe de la
passerelle.

- **Préfixe** : le même que sur la passerelle (/32, /40, /48, /56, /64 ou /96). `64:ff9b::/96` ne sert que pour les adresses
  d'Internet : pour joindre aussi vos appareils en IPv4 privé, prenez un préfixe à vous.
- **Réseaux concernés** : ceux des appareils en IPv6 seul. Vide = tous les clients autorisés à la résolution. Un autre serveur DNS
  qui interroge vos zones reçoit toujours la vraie réponse.
- Si la recherche de l'adresse IPv4 échoue, le client reçoit une erreur et redemande, au lieu de retenir « pas d'adresse ».
- Les noms inverses (PTR) de ces adresses mènent à ceux des adresses IPv4.
- Ces adresses ne sont pas signées par DNSSEC : un client qui valide lui-même (bits DO et CD) reçoit la vraie réponse, sans elles.

### 4. Cache

**Panne d'Internet** : quand les redirecteurs ne répondent pas (panne, délai dépassé, SERVFAIL), Leazone donne la
dernière réponse connue, même périmée, au plus tard après 1,8 s d'attente (RFC 8767, activé par défaut, 1 jour maximum).
Ces réponses ont un TTL de 30 s et l'origine *cache périmé* dans les journaux et les statistiques. Un nom bloqué entre-temps
le reste, et une réponse refusée par DNSSEC n'est jamais donnée.

**Renouvellement avant expiration** (activé par défaut, *Paramètres > DNS*) : un nom encore demandé dans le dernier dixième de sa
durée de vie est redemandé en arrière-plan, sans faire attendre le client. Une seule fois par réponse, 20 à la fois au plus,
jamais quand le serveur est très chargé, ni pour une durée de vie de moins de 30 s.

TTL minimum / maximum, TTL négatif maximum et taille dans *Paramètres > DNS*. Bouton **Vider le cache**
(tout, ou un seul nom et ses sous-domaines).

---

## DHCP multi-VLAN

### Deux façons de servir un VLAN (utilisables en même temps)

| Mode | Quand | Réglage de l'étendue |
|---|---|---|
| **Direct** | L'hôte a une patte dans le VLAN (sous-interface sur un port trunk, ex : `eno1.20`) | *Interface* = `eno1.20`, et DHCP activé sur cette interface dans *Interfaces* |
| **Relais** | Le routeur ou le switch relaie les requêtes (`ip helper-address`, DHCP relay) | *Relais* activé. L'étendue est choisie selon l'adresse du relais (giaddr) |

Exemples de relais vers Leazone (IP `192.168.1.2`) :

```text
! Cisco IOS
interface Vlan40
 ip address 10.40.0.1 255.255.255.0
 ip helper-address 192.168.1.2
```

```text
# MikroTik RouterOS
/ip dhcp-relay add name=relay-vlan40 interface=vlan40 dhcp-server=192.168.1.2 local-address=10.40.0.1 disabled=no
```

En HA, mettez les **deux** nœuds en `helper-address`.

### Isolation stricte

- Une requête reçue en direct ne sert **que** l'étendue liée à l'interface d'arrivée. Une demande routée depuis un autre
  réseau (sans relais) est ignorée, sauf le renouvellement et la libération d'un client relayé.
- Une requête relayée ne sert que l'étendue dont le réseau contient l'adresse du relais (giaddr), ou dont les
  *agents relais supplémentaires* listent cette adresse. Une requête relayée envoyée depuis un réseau servi en
  direct est ignorée (un poste qui forgerait giaddr) : si votre relais est sur un réseau servi en direct et envoie
  depuis une autre adresse que giaddr, ajoutez cette adresse aux *agents relais supplémentaires* de l'étendue.
- Tant que cette liste est vide, une requête relayée doit venir de giaddr, de la passerelle de l'étendue ou du **routeur
  par lequel l'hôte joint le réseau du relais** (table de routage : `ip route get <giaddr>`). Un relais qui envoie depuis
  une autre adresse est refusé : il apparaît dans *Journaux > DHCP* (événement *ignoré*) avec l'adresse à ajouter aux
  *agents relais supplémentaires*. Avec une liste, seuls giaddr, la passerelle et les adresses listées sont acceptés
  (et ce routeur, si giaddr lui-même est listé).
- Les options de choix du réseau (82.5 *link selection*, 118 *subnet selection*) ne sont prises en compte que si le
  relais est listé dans les *agents relais supplémentaires* de l'étendue qu'elles désignent ; sinon elles sont ignorées
  (un client pourrait les forger).
- Une requête relayée reçue sur une interface où des clients sont servis en direct est refusée, sauf si la route vers le
  relais passe par là ou si le relais est listé. Avec `NET_RAW`, Leazone connaît aussi la machine qui envoie chaque
  paquet (MAC de la trame) : une fois le routeur du relais reconnu, une autre machine qui écrit son adresse est refusée.
  Pas de contrôle de MAC si le routeur n'envoie pas avec la MAC à laquelle il répond (paires HSRP ou VRRP). Filtrez
  tout de même UDP 67 sur l'interface WAN avec le pare-feu de l'hôte, et gardez le filtre des adresses sources
  falsifiées du noyau (`net.ipv4.conf.*.rp_filter`, 1 ou 2) actif.
- Une libération ou un refus d'adresse (DECLINE) est un simple paquet, que n'importe qui peut écrire au nom d'un autre.
  Avec `NET_RAW`, il doit venir de la machine qui a pris le bail (un répéteur Wi-Fi est reconnu), et le bail est gardé
  si l'appareil répond encore à son adresse (ARP, ou ping derrière un relais) : une libération prend donc environ
  2 secondes. Un message refusé est signalé dans *Journaux > DHCP* (*ignoré*), le bail court alors jusqu'à sa fin.
  Un client relayé change de nom en redemandant son adresse par le relais, pas en renouvelant.
- De même, une demande faite au nom d'un appareil par une autre machine ne lui prend ni son bail ni son nom DNS : l'ancien
  bail ne se termine que quand plus personne ne répond à son adresse. Sans `NET_RAW`, Leazone ne sait pas quelle machine
  envoie : gardez cette capacité (elle est dans les fichiers compose fournis).
- Une même machine (MAC de la trame) ne prend pas plus de la **moitié des adresses** d'une étendue sous d'autres MAC (16 sont
  toujours permises). Un hôte de machines virtuelles ou un répéteur Wi-Fi qui en a besoin de plus : agrandissez la plage, ou
  réservez des adresses (elles ne comptent pas). Leazone ne voit pas un poste qui change aussi la MAC de ses trames : limitez
  le nombre de MAC par port sur le commutateur (*port security*), surtout pour un réseau invités.
- Protection contre les inondations : 64 requêtes traitées à la fois (32 par réseau, 48 par interface), 10 requêtes
  d'affilée puis 1/s par adresse MAC, 200/s par interface ou réseau relayé, 1000/s en tout par interface. Au-delà, les
  paquets sont ignorés (les clients réessaient).
- Aucune étendue trouvée → pas de réponse. Une demande d'adresse d'un autre réseau → refus (NAK).
- Deux étendues ne peuvent pas avoir des réseaux qui se chevauchent.

### IPv6 : DHCPv6

Sans étendue IPv6, les appareils prennent leur adresse eux-mêmes (SLAAC). Leazone peut leur donner **les serveurs DNS et le
domaine de recherche** (DHCPv6 *Information-Request*, RFC 3736), réglé en bas de la page *Étendues* :

- Cochez les interfaces servies. Serveurs DNS vides : Leazone donne ses propres IPv6 globales ou ULA sur
  l'interface d'arrivée (pas les lien-local).
- Le routeur doit annoncer le drapeau **O** (*other configuration*) dans ses RA, sinon les clients ne demandent
  rien. Les requêtes relayées (*Relay-Forward*) sont acceptées depuis un relais en adresse privée ou lien-local, ou dans
  un réseau de l'hôte ou d'une étendue.
- Sans étendue IPv6, les demandes d'adresse (*Solicit/Request*) sont comptées puis ignorées, pour laisser répondre
  un autre serveur s'il y en a un.
- Port UDP **547** (`LEAZONE_DHCP6_PORT` pour les tests), réseau de l'hôte et `CAP_NET_BIND_SERVICE` comme pour le
  DHCP IPv4. Limite : 2 réponses/s par client (20 d'affilée), 100/s par relais ; par interface,
  200/s en direct et 500/s par relais. En HA, réglages partagés, les deux nœuds répondent
  (même contenu).

### IPv6 : donner des adresses (DHCPv6 avec état)

Facultatif. Créez une **étendue IPv6** en bas de la page *Étendues* : réseau (/64 à /120), plage (65 536 adresses au
plus), exclusions, durées, DNS et domaine. Les baux sont dans *Baux > IPv6*, les réservations (par DUID ou par MAC)
en bas de la page *Réservations*. Le DHCPv6 doit être activé sur l'interface (réglage ci-dessus), et Leazone doit avoir
une adresse dans ce réseau, ou recevoir les demandes d'un relais.

**À régler sur le routeur** (Leazone n'envoie pas de RA) :

- drapeau **M** (*managed*) dans les RA, sinon les clients ne demandent pas d'adresse ;
- préfixe annoncé **sans le drapeau A** (*autonomous*) si vous ne voulez que des adresses données par Leazone ; avec A,
  les appareils ont aussi une adresse SLAAC. Gardez le drapeau **L** (*on-link*) ;
- la route par défaut vient toujours des RA : le DHCPv6 ne la donne pas.

À savoir :

- **Android ne sait pas demander une adresse en DHCPv6** : sans SLAAC (drapeau A), il n'a pas d'IPv6 sur ce réseau.
- Une seule adresse par interface d'appareil (IA_NA). Pas de délégation de préfixe (IA_PD) ni d'adresses temporaires.
- Une seule étendue active par réseau (la première dans l'ordre des adresses est utilisée).
- Si votre fournisseur change votre préfixe, utilisez une adresse locale (ULA, `fd…`) pour l'étendue.
- Chaque bail peut créer un **AAAA** et son **PTR** (`ip6.arpa`), comme en IPv4. Un appareil garde le même nom en IPv4
  et en IPv6 si Leazone le reconnaît à sa MAC. Sinon le nom reste au premier des deux baux qui l'a pris.
- La MAC est celle de la trame reçue (nécessite `NET_RAW`, sinon elle reste inconnue), ou l'option 79 du relais : un client écrit ce qu'il veut dans son
  DUID. Celle du DUID ne sert qu'à l'affichage et à trouver l'adresse réservée ; elle ne donne pas le nom d'une
  réservation ni celui d'un autre appareil, sauf derrière un relais qui n'envoie pas l'option 79 (activez-la).
- Un appareil dont le DUID contient la MAC d'une autre de ses cartes : réservez-le par son DUID pour garder le nom de la
  réservation.
- Clients directs : seules les demandes multicast depuis une adresse lien-local sont acceptées.
- **Relais** : un relais n'est pas authentifié. Sur un réseau de l'hôte, seul un routeur est accepté (la première demande
  peut attendre quelques secondes) ; dans le réseau d'une étendue, il ne sert que ce réseau et son adresse doit être
  hors de la plage ; tout autre relais est refusé tant qu'il n'est pas listé. Pour n'accepter que les vôtres (conseillé), ou pour un relais
  refusé, donnez leurs adresses dans *Relais autorisés* (carte *IPv6 (DHCPv6)*). Un relais refusé est signalé dans *Journaux > DHCP*.
- *Libérer* un bail : l'appareil peut garder l'adresse jusqu'à son prochain renouvellement.

**En HA**, même principe qu'en IPv4 : chaque nœud donne la moitié des adresses et sert la moitié des clients (en
actif/passif, seul le primaire donne des adresses) ; un client qui attend depuis 5 s est servi par les deux. Les baux
sont copiés à l'autre nœud avant la réponse. Quand l'autre nœud ne confirme pas, un bail sur **une de ses** adresses
n'est pas prolongé : le client garde sa fin actuelle, puis reçoit une autre adresse. Deux clients n'ont donc jamais la
même adresse. Un bail libéré pendant une coupure entre les nœuds suit la même règle qu'en IPv4. Pendant une mise à jour,
un nœud d'une version plus ancienne ignore les étendues IPv6.

### Pour chaque étendue

Plage, exclusions, durée du bail, passerelle, DNS, domaine, NTP, options personnalisées (code + type + valeur),
réservations par MAC ou identifiant client, ping avant attribution (option, nécessite `NET_RAW`),
seuil d'alerte de remplissage (80 % par défaut).

- **Démarrage réseau (PXE)** : serveur de démarrage et fichier de démarrage par étendue, et **classes de clients**
  (option 60, 77, 93 ou début d'adresse MAC) qui donnent d'autres réglages à certains clients (ex. `undionly.kpxe`
  pour le BIOS, `ipxe.efi` pour l'UEFI). Bouton **Préréglage PXE**. Ordre : étendue < classe < réservation.
- **Clients connus seulement** : seuls les appareils qui ont une réservation reçoivent une adresse.
- **Réservations en CSV** : export, et import avec aperçu ligne par ligne (tout ou rien, 5000 lignes au plus). 5000 réservations
  au plus par étendue. Un fichier exporté peut être importé de nouveau sans rien changer. Une colonne absente du fichier
  laisse la valeur enregistrée ; une case vide l'efface. Les adresses de Leazone (ce serveur, l'autre nœud, l'IP virtuelle)
  sont refusées.
  Bouton **Prochaine IP libre** dans la fenêtre d'une réservation.

### DNS automatique

Domaine des noms : champ **Domaine DNS** de l'étendue. Vide, il suit le domaine de l'étendue : si celui-ci change, les noms
des baux passent dans le nouveau domaine.

Quand un client obtient un bail avec un nom d'hôte, Leazone crée :
- un **A** dans le domaine DNS de l'étendue (ex : `tablette.invites.lan`, zone créée si besoin) ;
- un **PTR** dans la zone inverse du réseau (créée automatiquement avec l'étendue).

Ils sont supprimés à la fin du bail. Un enregistrement **manuel** n'est jamais remplacé, et un nom déjà pris par
un autre client actif n'est pas volé. Le nom d'une réservation passe avant celui envoyé par le client, et
reste à elle : un autre client ne peut pas le prendre, même quand l'appareil réservé est éteint. Un enregistrement manuel
créé après coup passe devant celui du DHCP du même nom. Une zone supprimée puis recréée (ou rétablie par *Annuler* ou
une restauration) retrouve les noms des baux en cours, y compris ceux donnés pendant son absence. En HA, si chaque nœud a
donné le même nom à un appareil différent pendant une coupure, les deux gardent ensuite le même appareil (l'IPv4 d'abord).

**Appareil qui change de VLAN.** Son nom le suit sur sa nouvelle adresse (même MAC et même identifiant client), en
quelques secondes, si l'ancienne ne répond plus en ARP (droit `NET_RAW`). Si elle répond, ou si Leazone ne peut pas
vérifier (ancien réseau derrière un relais ou injoignable, IPv6), le nom reste à l'ancien bail jusqu'à sa fin. En HA, la
vérification d'un seul nœud suffit : l'autre fait pareil. Limite : un appareil éteint passe pour parti, et la MAC se copie :
donnez une **réservation** avec un nom aux appareils importants.

**Noms à protéger.** Un appareil choisit son nom et peut prendre tout nom libre du domaine. Il ne peut pas prendre, sans
réservation, un nom qui existe seulement dans une vue. Si la zone a un `*` manuel (A, AAAA ou CNAME), **aucun appareil sans
réservation n'y est enregistré** : il passerait devant le `*` et recevrait les clients d'un de vos services. Le refus est écrit
dans le journal de Leazone. Pour garder les noms automatiques avec un `*`, donnez aux clients DHCP leur propre sous-domaine
(ex : `invites.maison.lan`, une zone à part), ou réservez les appareils à nommer. Un nom déjà donné reste jusqu'à la fin du bail.

Les noms `wpad`, `isatap` et `localhost` ne sont jamais enregistrés pour un client qui les envoie lui-même (un
poste pourrait se faire passer pour le proxy du réseau) ; une réservation créée par l'admin peut les utiliser.
*Convertir en réservation* ne reprend le nom envoyé par le client que si le DNS l'a accepté pour lui.

### Appareils

*Appareils* (menu *Vue d'ensemble*) liste tout ce que Leazone a vu : baux en cours et passés, réservations, et
appareils à IP fixe repérés par leurs questions DNS. Le réseau n'est jamais scanné.

- Donnez un **nom**, une **note** et des **étiquettes** à un appareil (ici ou depuis sa fiche). Le nom remplace le nom
  d'hôte dans les baux, le journal DNS, les statistiques et le tableau de bord ; le DNS n'est pas modifié. Ces textes
  sont dans la sauvegarde et partagés entre les deux nœuds. Une IPv6 qui contient une adresse MAC ne prend le nom de
  l'appareil que si le réseau local le confirme (table des voisins) : derrière un routeur, l'adresse est affichée seule.
- Filtres par état, VLAN et étiquette, recherche, export CSV. **Oublier** retire un appareil absent : il est annoncé
  comme nouveau s'il revient.
- **MAC aléatoire** : adresse privée choisie par le téléphone ou l'ordinateur. Elle n'a pas de fabricant et peut
  changer : l'appareil apparaît alors une seconde fois. Oubli automatique après 90 jours (400 jours pour les autres),
  et des plus anciens au-delà de 20 000 appareils, sauf si vous lui avez donné un nom, une note ou une étiquette.
- La dernière activité vient des baux et des questions DNS **posées à ce nœud** : elle peut différer d'un nœud à
  l'autre. Les questions DNS sont gardées en mémoire 24 h : un appareil à IP fixe sans nom donné disparaît ensuite.
- **Fabricant** : listes publiques de l'IEEE (*Registration Authority*, MA-L, MA-M et MA-S), copiées dans le programme ;
  aucune recherche sur Internet. Pour les mettre à jour : `go generate ./internal/devices/oui`.

### Pages utiles

- **VLAN** : une carte par VLAN avec le remplissage de chaque étendue, les baux actifs et le mode (direct/relais).
- **Baux** : temps réel, filtres par VLAN/étendue/état, option 82 (circuit-id, remote-id) des clients relayés,
  boutons *Libérer*, *Convertir en réservation* et *Réveiller* (Wake-on-LAN).
- **Carte des adresses** (*Étendues > Carte des adresses*) : une case par IP (bail, réservée, libre, conflit,
  exclue, hors plage), avec recherche et détail.
- **Fiche client** (clic sur une IP ou une MAC) : bail, réservation, domaines demandés et bloqués, historique DHCP.
  *Réveiller* envoie un paquet Wake-on-LAN vers la diffusion du réseau de l'étendue ; sur un réseau relayé, le
  routeur doit transmettre les diffusions dirigées (souvent coupé par défaut).

---

## Importer depuis Technitium

*Paramètres > Import* (admin) lit votre ancien serveur Technitium par son API HTTP :

1. Dans Technitium : *Administration > Sessions > Create Token* (ou utilisez un compte et son mot de passe).
2. Dans Leazone : URL (ex : `http://10.0.0.5:5380`), jeton, puis **Prévisualiser** : rien n'est écrit.
3. Vérifiez la liste, puis **Importer** : seul ce que montrait l'aperçu est créé. Une zone, un redirecteur ou une étendue
   modifié entre-temps dans Technitium est signalé en erreur ; refaites alors un aperçu.

| Importé | Détail |
|---|---|
| Zones primaires | Tous les enregistrements A, AAAA, CNAME, MX, TXT, SRV, PTR, NS, CAA, HTTPS, SVCB, TLSA, SSHFP, NAPTR, URI, DNAME. Les types propres à Technitium (APP, FWD, ALIAS…) sont ignorés et signalés. Un enregistrement refusé (nom avec « / » hors d'une zone inverse…) est nommé avec la raison. Les noms écrits par le DHCP de Technitium ne sont pas repris si l'étendue l'est : chaque appareil retrouve le sien quand il obtient ou renouvelle son bail auprès de Leazone |
| Zones « Forwarder » | Deviennent des redirecteurs conditionnels (UDP, TCP, DoT, DoH ; QUIC n'est pas géré), chacun pour le nom de son enregistrement FWD (`*.domaine` devient `domaine`). Les autres enregistrements de ces zones ne sont pas importés, ils sont listés |
| Redirecteurs globaux | Seulement si Leazone n'en a pas encore |
| Étendues DHCP | Plage, masque, bail, passerelle, DNS, domaine, NTP, exclusions, options, ping, réservations. Mode direct si l'hôte a une interface dans le réseau, sinon relais. « Utiliser ce serveur DNS » : l'adresse de Leazone remplace celle de Technitium (aucune en mode relais : à indiquer dans l'étendue ; en cluster, mettez l'IP virtuelle). La passerelle et les serveurs (DNS, WINS, NTP) situés dans la plage deviennent des exclusions, car Technitium ne les distribue pas. Les zones DNS de l'étendue sont créées si besoin |

Rien d'existant n'est écrasé : un objet du même nom est ignoré. Les baux en cours ne sont pas importés
(les clients renouvellent leur adresse auprès de Leazone). Le jeton ou le mot de passe ne sert que pour cette requête
et n'est pas enregistré.

---

## Modules optionnels : blocage et DNSSEC

Désactivés par défaut. *Paramètres > Modules* (admin) : on/off **sans redémarrage**, appliqué aux deux nœuds en HA.
Les pages *Blocage* et *DNSSEC* n'apparaissent que si le module est actif.

### Blocage des publicités et traqueurs

1. *Blocage > Listes > Ajouter* : une URL (formats hosts, domaines, AdBlock `||domaine^` ; détection automatique).
   Trois listes connues sont proposées en un clic. La liste est téléchargée tout de suite, puis toutes les 24 h
   (réglable) ; bouton **Mettre à jour maintenant**.
2. **Liste noire / liste blanche** manuelles : un domaine bloque ou autorise aussi ses sous-domaines.
   **La liste blanche gagne toujours.** Les exceptions AdBlock (`@@||domaine^`) sont respectées.
   Entre deux `/`, la règle est une **expression régulière** : `/^ads?[0-9]*\./` bloque `ad.example.com` et
   `ads12.example.com`. Elle est cherchée dans le nom entier, en minuscules et sans le point final : mettez `^` et `$` pour
   viser le début ou la fin. Syntaxe RE2 (sans références arrière ni `(?=…)`), 200 caractères, 100 expressions au plus pour
   les deux listes.
3. **Où bloquer** : par réseau client (ex : `192.168.30.0/24`), par VLAN ou par interface.
   La règle la plus précise gagne (réseau, puis VLAN, puis interface), sinon le réglage par défaut.
   Le VLAN et l'interface sont ceux du réseau de l'adresse du client. Pour un client derrière un routeur, ce sont ceux de
   l'interface par laquelle le serveur lui répond (sa table de routage), quelle que soit l'adresse de Leazone interrogée :
   préférez alors une règle par réseau client.
   Une règle peut être **limitée à certaines heures** (ex : VLAN des enfants bloqué de 21 h à 7 h, tous les jours),
   à l'heure du serveur (variable `TZ`). Hors de ces heures, la règle suivante ou le réglage par défaut s'applique.
4. **Réponse** : `NXDOMAIN` (défaut) ou adresse nulle `0.0.0.0` / `::`. La réponse porte le code EDE « Blocked ».
5. **Pause** : 5 min, 1 h, 24 h (les deux nœuds), bouton *Reprendre*.

Les traqueurs cachés derrière un CNAME (« CNAME cloaking ») sont bloqués aussi. *Tester un domaine* dit si un nom
est bloqué et par quelle liste. Les statistiques (% bloqué, domaines les plus bloqués) sont celles du nœud affiché.
En HA, chaque nœud télécharge les listes lui-même (seul l'abonnement est répliqué).

> L'adresse d'une liste n'est montrée en entier qu'aux administrateurs : ce qui suit le `?` peut être une clé.
>
> Le conteneur télécharge les listes : il lui faut un accès HTTPS sortant (proxy : `HTTPS_PROXY` est respecté).
> Une liste a au plus 100 Mo et 5 millions de domaines (12 millions pour toutes les listes). Elle peut venir d'un serveur
> de votre réseau si son adresse le dit : une adresse IP, un nom local (`nas`, `.lan`, `.local`, `.internal`,
> `.home.arpa`…) ou un nom d'une zone de Leazone. Un nom public qui mène à une adresse interne est refusé, comme une
> redirection d'un serveur d'Internet vers une adresse interne (derrière un proxy, une redirection vers un serveur dont le
> nom ne peut pas être vérifié l'est aussi).

### Blocage par service et recherche sécurisée

*Blocage > Services* : un clic bloque YouTube, TikTok, Instagram, Discord, Roblox, Fortnite, ChatGPT… (une quarantaine
de services) pour tout le réseau. **Ajouter une règle** limite le blocage à un VLAN, un réseau client ou une
interface, et à certaines heures (ex : TikTok bloqué pour le VLAN des enfants de 21 h à 7 h).

La **recherche sécurisée** impose la version filtrée de Google (tous ses domaines nationaux), Bing, DuckDuckGo et
YouTube (modéré ou strict) : ces noms mènent aux serveurs filtrés prévus par chaque moteur. Seuls les noms de recherche
sont redirigés, pas Gmail ni Google Drive.

- Les règles s'ajoutent. La **liste blanche** et la **pause** gardent la priorité.
- Une cible « Ne pas bloquer » (*Où bloquer*) échappe aussi aux services bloqués pour une cible **plus large**. Une règle
  de services pour la même cible, ou une plus précise, s'applique quand même.
- *Tester un domaine* dit quelle règle bloque ou redirige un nom, et lesquelles ne comptent pas pour ce client à cette
  heure. Les journaux montrent l'origine « recherche sécurisée ».
- Certains services partagent leurs domaines avec d'autres : la page le signale (ex : bloquer Facebook coupe le bouton
  « Se connecter avec Facebook »).

> C'est un filtre **DNS** : un VPN, le relais privé iCloud, le DNS sécurisé d'un navigateur ou une application qui
> utilise des adresses IP y échappent. Pour un filtrage plus strict, interdisez aussi les autres DNS sur le pare-feu.
> En HA, les deux nœuds doivent être à la même version : un nœud plus ancien ignore ces règles.

### DNSSEC : signer vos zones

1. *DNSSEC* > choisir la zone > **Signer la zone** : ECDSA P-384 (recommandé), ECDSA P-256 ou Ed25519, puis NSEC3
   (recommandé, cache la liste des noms) ou NSEC.
2. Copiez l'enregistrement **DS** affiché et donnez-le à votre registrar (bureau d'enregistrement).
3. Une fois le DS publié, cliquez **J'ai publié le DS**.

| Clé | Rôle | Changement |
|---|---|---|
| ZSK | Signe les enregistrements | **Automatique** tous les 90 jours (nouvelle clé annoncée 2 h avant, ancienne gardée 2 jours) |
| KSK | Signe les clés (c'est elle que vise le DS) | **Manuel** : *Changer la KSK*, publiez le nouveau DS, puis *J'ai publié le DS* |

- Les clés sont créées une seule fois sur le primaire puis **répliquées chiffrées** : les deux nœuds signent avec les
  mêmes clés. Les signatures sont valables 15 jours et renouvelées chaque jour, sans action.
- *Exporter les clés* (admin + revérification passkey/TOTP) : fichier au format BIND, **contient les clés privées**.
- *Arrêter la signature* : **retirez d'abord le DS chez le registrar**, sinon les résolveurs qui valident
  ne pourront plus joindre la zone.

Vérifier depuis un poste (BIND 9.18+), avec le DS de la zone :

```bash
cat > anchors.conf <<'END'
trust-anchors { maison.lan. static-ds 12345 14 2 "ABCDEF..."; };
END
delv @192.168.1.2 -a anchors.conf +root=maison.lan nas.maison.lan A   # « ; fully validated »
```

**Passer une zone déjà signée à P-384** : ouvrez la zone dans *DNSSEC*, puis **Passer à P-384**. La zone reste valide à chaque étape.

| Étape | Ce qui se passe | Durée |
|---|---|---|
| 1 | La zone est signée avec les deux algorithmes | Le plus long TTL de la zone + 2 h |
| 2 | Les nouvelles clés sont publiées | 2 h |
| 3 | **À vous** : chez le registrar, remplacez l'ancien DS par le nouveau, puis cliquez **J'ai publié le DS** | Sans limite |
| 4 | Les anciennes clés, puis leurs signatures, sont retirées | 2 jours et 2 h |

- Vérifiez d'abord que votre registrar accepte l'**algorithme 14**. Sinon, *Annuler le changement* est possible jusqu'à l'étape 3.
  N'annulez pas si le nouveau DS est déjà chez le registrar : la zone ne serait plus joignable.
- Zone locale, sans DS : arrêtez la signature, puis signez la zone à nouveau avec P-384.
- Pendant le changement, les réponses contiennent deux signatures, et la ZSK ne change pas toute seule.
- Après un retour à la version 1.13.1 ou avant, une zone en P-384 reste signée, mais sa ZSK ne change plus.

### DNSSEC : valider les réponses des redirecteurs

Option séparée (*Paramètres > Modules*). Leazone vérifie lui-même la chaîne de confiance depuis la racine
(ancres officielles de l'IANA, clés 20326 et 38696) :

- réponse signée et valide : bit **AD** pour les clients qui le demandent ;
- domaine non signé (prouvé par la zone parente) : réponse normale, sans AD ;
- signature fausse ou absente là où elle est obligatoire : **SERVFAIL** (code EDE « DNSSEC Bogus »).
  Un client peut passer outre avec le bit CD (`dig +cd`) ;
- validation trop longue (plus de 8 s, ou bien plus de calculs que n'en demande un vrai domaine) : **SERVFAIL** aussi
  (code EDE « DNSSEC Indeterminate »), réessayé à la requête suivante.

> Les redirecteurs doivent transmettre les données DNSSEC (1.1.1.1, 9.9.9.9, 8.8.8.8 le font). Un redirecteur
> qui les supprime rend tous les domaines signés « bogus » : désactivez alors la validation.

---

## Tableau de bord, journaux et supervision

### Tableau de bord

Mis à jour en direct (toutes les 2 s) : requêtes/s, taux de cache, temps de réponse (médiane et 95 %), part de
NXDOMAIN, top domaines, top clients (avec le nom de leur bail DHCP), domaines bloqués, types de requêtes, état et
latence de chaque redirecteur, remplissage de chaque étendue DHCP, état de la HA (pair, témoin, dernière synchro,
baux servis par chaque nœud), derniers baux et dernières requêtes bloquées. Ce sont les chiffres **du nœud affiché**.
Les chiffres sur 24 h survivent à un redémarrage.

- **▲ ▼** : écart avec les 24 h d'avant, affiché dès que le nœud a deux jours complets de statistiques.
- *Personnaliser* : cacher ou déplacer chaque bloc (gardé dans le navigateur).
- L'icône d'un appareil (téléphone, TV, imprimante…) est **devinée d'après son nom** : c'est une aide visuelle, pas une
  information vérifiée.
- Les logos des sites sont **dans Leazone** ([Simple Icons](https://simpleicons.org), CC0) : rien n'est demandé à Internet.
  Un site sans logo a sa première lettre (Microsoft et Amazon, par exemple, ne sont pas dans ce jeu). Un logo dit
  seulement que le nom est dans le domaine de la marque. Les marques restent la propriété de leurs titulaires.

La ligne du haut dit si tout fonctionne : DNS, redirecteurs, DHCP, cluster et certificat, avec un lien vers la page à ouvrir.

### Statistiques (page *Statistiques*)

L'historique du nœud sur **24 h, 7, 30 ou 90 jours** (une valeur par heure, ou par jour pour 30 et 90 jours) :

| Onglet | Contenu |
|---|---|
| DNS | Requêtes par origine de la réponse (cache, zones locales, redirecteurs, bloquées, erreurs), heure de pointe, codes de réponse (NXDOMAIN, SERVFAIL…), types de requêtes (part et évolution), temps de réponse (médiane et 95 %), disponibilité et latence de chaque redirecteur, top domaines, clients et bloqués |
| DHCP | Événements par type (offres, attributions, refus, conflits, libérations, expirations, ignorés), remplissage de chaque étendue dans le temps et son maximum |
| Haute disponibilité (en cluster) | Bascules (date, nouveau primaire, raison), temps passé primaire par nœud, pair et témoin joignables, baux servis par chaque nœud (partage 50/50) |

- Un résumé par heure est enregistré dans `/data/logs.db` (une ligne par heure, chaque minute), gardé **90 jours**,
  quelle que soit la rétention des journaux. Il est stocké **par nœud**, comme les journaux.
- En cluster, la page montre par défaut **tout le cluster** : le nœud affiché demande ses chiffres à l'autre nœud
  (port de cluster, mTLS) et les additionne. Le choix d'un seul nœud reste possible. Un nœud injoignable est signalé
  et laissé de côté.
- Redirecteurs et HA : un relevé par minute (temps de la dernière réponse du redirecteur ; rôle, pair, témoin et baux
  pour la HA). Avec un témoin conteneur, seul le primaire le contacte : « témoin joignable » est mesuré par lui.
- Les classements gardent 100 noms par heure. Si la journalisation DNS est désactivée, aucun nom de domaine ou de
  client n'est enregistré : les classements ne couvrent alors que les dernières 24 h (en mémoire).
- *Vider les journaux* efface aussi ces statistiques. Les compteurs des dernières 24 h restent, sans aucun nom.
- Bouton *Exporter CSV* (séparateur `;`, virgule décimale). API : `GET /api/v1/stats?period=7d`.

### Journaux (page *Journaux*)

| Onglet | Contenu |
|---|---|
| Requêtes DNS | Heure, client, nom, type, réponse, origine (local, cache, redirecteur, bloqué…), latence. Filtres par nom, client ou réseau (`192.168.20.0/24`), type, réponse, origine, période. Mode « suivre en direct » |
| DHCP | Offres, attributions, refus (NAK) avec la raison, libérations, conflits, baux expirés, et clients **ignorés** (aucune étendue pour leur interface ou relais : utile quand un poste n'a pas d'IP) |
| Audit | Connexions et modifications (qui, quoi, quand, depuis quelle IP) |

- Stockés dans `/data/logs.db`, **par nœud** (non synchronisés).
- **Exporter CSV** (DNS et DHCP) : toutes les entrées qui correspondent aux filtres et à la période, pas seulement celles
  affichées, 50 000 au plus (les plus récentes). Séparateur `;`, heure locale du navigateur.
- Rétention réglable : 7 jours et 500 Mo par défaut ; les plus anciens partent en premier.
- Journalisation DNS désactivable (vie privée, ou très gros trafic). Sous forte charge, des entrées peuvent être
  sautées plutôt que de ralentir le DNS : le compteur « Perdues » l'indique.
- Un client qui pose plus de 100 questions par seconde (3000 d'un coup) reçoit ses réponses, mais le surplus n'est pas
  journalisé : il ne remplit pas le journal à la place des autres. La page le nomme.
- Quand il reste moins de 128 Mo (ou 10 % d'un petit disque) sur le disque des données, les journaux sont suspendus et
  reprennent seuls dès qu'il y a de la place. La page l'affiche et une alerte part (*Notifications*).

### Alertes (*Paramètres > Notifications*)

Canaux : **webhook** (JSON, compatible Slack/Mattermost/Discord), **ntfy**, **e-mail** (SMTP) et **syslog**
(RFC 5424, UDP ou TCP), plusieurs à la fois, avec un bouton **Tester**. Événements : bascule HA, changement de rôle,
autre nœud ou témoin injoignable, étendue presque pleine, autre serveur DHCP sur le réseau, redirecteur en panne, certificat bientôt expiré, liste de
blocage pas à jour, sauvegarde en échec, disque presque plein, connexion bloquée après trop d'échecs (un message par heure au plus),
nouvel administrateur, jeton d'API qui expire dans moins de 7 jours, journal d'audit presque plein, nouvelle version publiée, nouvel appareil sur le réseau (MAC jamais vue,
désactivé au départ). Un message « résolu » suit quand le problème disparaît ; la même alerte
n'est pas renvoyée avant 30 min (réglable). Si le rôle d'un nœud change sans arrêt, les messages s'espacent, mais le
dernier donne toujours son rôle réel. Au plus 10 messages par heure pour les nouveaux appareils : les suivants
sont regroupés (un message toutes les 2 h au-delà de 30 dans la journée). Les mots de passe et jetons des canaux sont chiffrés et
jamais réaffichés ; d'une adresse de webhook, seul le serveur est réaffiché, et d'un sujet ntfy, le début. Laissez-les tels
quels pour les garder.

Un envoi refusé ou sans réponse est refait après 1, 5, 15 et 30 min, puis 1, 2 et 4 h, seulement sur le canal en échec, les
alertes critiques d'abord. L'état de chaque canal (dernier échec, messages en attente ou abandonnés) est affiché dans la
page. Un redémarrage de Leazone oublie les messages en attente.

### Prometheus

`/metrics` demande un **jeton d'API** (*Mon compte > Jetons d'API*, portée « lecture » suffisante) :

```yaml
scrape_configs:
  - job_name: leazone
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/leazone_token
    tls_config:
      insecure_skip_verify: true   # ou ca_file: … si le certificat n'est pas public
    static_configs:
      - targets: ["192.168.1.2:8443", "192.168.1.3:8443"]
```

| Métrique | Contenu |
|---|---|
| `leazone_dns_queries_total`, `leazone_dns_answers_total{source}` | Requêtes, réponses par origine |
| `leazone_dns_cache_hits_total`, `leazone_dns_cache_entries` | Cache |
| `leazone_dns_cache_prefetched_total` | Réponses du cache renouvelées avant leur expiration |
| `leazone_dns_rate_limited_total` | Requêtes ignorées ou refusées par les limites anti-abus |
| `leazone_dns_forwarder_up`, `leazone_dns_forwarder_latency_seconds` | État de chaque redirecteur |
| `leazone_dhcp_scope_addresses`, `…_used_addresses`, `…_active_leases` | Remplissage des étendues |
| `leazone_dhcp6_scope_addresses`, `…_used_addresses`, `…_active_leases` | Remplissage des étendues IPv6 |
| `leazone_blocking_blocked_total`, `leazone_blocking_paused` | Blocage |
| `leazone_cluster_role{role}`, `leazone_cluster_peer_up`, `leazone_cluster_witness_reachable` | HA |

Exemple d'alerte : `leazone_dhcp_scope_used_addresses / leazone_dhcp_scope_addresses > 0.9`.

`/health` (sans authentification) répond `{"status":"ok"}` : pour un équilibreur ou une supervision simple.

---

## Sauvegarde et restauration

Toute la configuration (utilisateurs, passkeys, TOTP, jetons, certificat, zones, redirecteurs, étendues,
réservations, noms des appareils, VLAN, blocage, clés DNSSEC, réglages) tient dans **un fichier chiffré** par **votre
mot de passe** (Argon2id + AES-256-GCM). Seuls sa date, son nœud et sa version restent lisibles ; toute modification est
détectée. Les baux DHCP et les journaux n'y sont pas (les clients renouvellent leurs adresses).

Les fichiers faits par Leazone 1.7.1 ou avant ne sont pas entièrement chiffrés : comptes, empreintes de mots de passe,
zones et réservations y sont lisibles, et quelqu'un qui a déjà eu une sauvegarde et son mot de passe peut les modifier
sans que cela se voie. Ils ne se restaurent donc que si vous l'acceptez (case à cocher, ou `--accept-old-format`) :
seulement pour un fichier dont vous êtes sûr de la provenance. Supprimez les anciennes copies dont vous n'avez plus besoin.

**Depuis l'interface** : *Paramètres > Sauvegarde* (admin, revérification passkey/TOTP).

**Sauvegarde automatique** : *Paramètres > Sauvegarde > Sauvegardes automatiques*, activez « Une sauvegarde chaque
jour » et choisissez le mot de passe. Leazone écrit alors chaque jour `/data/backups/leazone-AAAAMMJJ.yaml` sur chaque
nœud et garde les 7 derniers.

**Copies hors du serveur** : *Paramètres > Sauvegarde > Copies hors du serveur*, jusqu'à 5 destinations. Le fichier du
jour, **déjà chiffré**, y est envoyé tel quel.

| Type | À savoir |
|---|---|
| Stockage S3 (AWS, MinIO, Backblaze B2, OVHcloud…) | HTTPS seulement. Autorité privée : collez son certificat PEM. La clé doit pouvoir lister, lire, écrire et supprimer |
| Serveur SFTP | Mot de passe ou clé privée sans phrase secrète. Le premier test montre l'empreinte du serveur : vous la confirmez, puis elle est vérifiée à chaque envoi |
| Dossier monté | Un partage SMB ou NFS monté dans le conteneur (voir ci-dessous) |

- **Tester** écrit, liste, relit et supprime un petit fichier. **Envoyer maintenant** fait une nouvelle sauvegarde, qui
  remplace celle du jour.
- Après un échec : nouvel essai 15 min plus tard, puis de plus en plus espacé (2 h au plus), et alerte « Sauvegarde en
  échec » (*Notifications*). La sauvegarde locale n'attend jamais ces envois.
- **Vérification** : une fois par semaine, Leazone relit la dernière copie de chaque destination et fait un essai de restauration,
  sans rien écrire. La page montre la date, et une alerte critique part si la copie est abîmée ou absente. Si vous avez changé le
  mot de passe des sauvegardes depuis cette copie, seul le contenu du fichier est comparé. Cela ne remplace pas un vrai essai de
  restauration de temps en temps.
- Les copies s'appellent `leazone-<nœud>-<identifiant>-AAAAMMJJ.yaml`. Leazone ne supprime que celles qui portent
  l'identifiant de **ce** nœud : plusieurs installations peuvent partager un dossier.
- En HA, seul le primaire envoie ; chaque nœud a ses propres copies. Testez les destinations **depuis les deux nœuds**.
- Un secret enregistré n'est jamais réaffiché. Il est à ressaisir si le serveur ou le compte change.
- Pour restaurer sur une installation neuve : ajoutez la destination, puis *Restaurer > Depuis une destination*. Il faut
  le mot de passe des sauvegardes.

Monter un partage réseau : ajoutez un volume dans le fichier compose, sur chaque nœud, puis indiquez `/backup` comme
dossier. Docker monte lui-même le partage : s'il est injoignable, le conteneur ne démarre pas au lieu d'écrire à côté.

```yaml
services:
  leazone:
    volumes:
      - leazone-backup:/backup      # en plus des volumes existants

volumes:
  leazone-backup:
    driver: local
    driver_opts:
      # SMB / CIFS (NAS, Windows). uid et gid : ceux de LEAZONE_UID / LEAZONE_GID
      type: cifs
      device: //192.168.1.10/sauvegardes
      o: "addr=192.168.1.10,username=leazone,password=${NAS_PASSWORD},vers=3.0,uid=1000,gid=1000,file_mode=0600,dir_mode=0700"
      # NFS : remplacez les trois lignes par
      # type: nfs
      # device: ":/export/sauvegardes"
      # o: "addr=192.168.1.10,nfsvers=4,rw,soft,timeo=100"
```

En NFS, le dossier exporté doit appartenir à l'UID du conteneur (1000 par défaut).

**En ligne de commande** (avec la sauvegarde automatique activée, son mot de passe est pris par défaut) :

```bash
docker exec leazone /leazone backup > leazone-backup.yaml
```

```bash
docker exec -i leazone /leazone restore - < leazone-backup.yaml
```

(`--password-file <fichier>` donne un autre mot de passe ; `--dry-run` vérifie le fichier et le mot de passe sans
rien changer ; `--keep-tokens` et `--accept-old-format` : voir ci-dessous et ci-dessus.)

Bon à savoir :

- La restauration **remplace** toute la configuration et ferme toutes les sessions.
- Sur l'installation d'où vient la sauvegarde, rien de ce qui a été retiré depuis ne revient : un compte supprimé revient
  **désactivé** et sans jeton d'API ; un mot de passe changé, un compte désactivé ou un rôle abaissé gardent leur valeur
  actuelle ; une clé TSIG supprimée n'est pas restaurée. Restent aussi tels qu'ils sont aujourd'hui : passkeys, TOTP et
  codes de secours des comptes existants, réglages *Sécurité*, *SSO* et *Général* (dont le mot de passe des sauvegardes),
  destinations des sauvegardes, droits des clés TSIG et droits de copie des zones (aucun pour une zone supprimée depuis).
  La vérification et le résultat listent ce qui diffère de la sauvegarde.
- Un compte créé après la sauvegarde disparaît, avec ses passkeys, son TOTP et ses codes de secours.
- Le numéro de série des zones ne recule pas : les serveurs qui les copient reprennent le contenu restauré.
- Sur une **installation neuve**, tout vient de la sauvegarde : reconnectez-vous avec son compte admin. Leazone ne peut
  pas savoir ce qui a été retiré depuis : les jetons d'API de la sauvegarde sont listés et **révoqués**, créez-en de
  nouveaux pour vos scripts. Pour les garder (y compris ceux révoqués entre-temps) : case à cocher après la vérification,
  ou `--keep-tokens`.
- Les passkeys restent valables si l'adresse de l'interface (adresse publique) est la même.
- En HA, restaurez sur le **primaire** : le secondaire reprend tout seul la nouvelle configuration.
- Une sauvegarde faite par une version plus récente est refusée (mettez Leazone à jour d'abord).
- Perte du mot de passe = sauvegarde inutilisable. Gardez-le avec vos codes de secours.

---

### Annuler une modification (page *Historique*)

La page *Historique* (menu Système, réservée aux administrateurs) garde chaque modification de la configuration : qui,
quand, et chaque valeur **avant et après**.

- **Annuler cette modification** remet les valeurs d'avant : une zone supprimée revient avec ses enregistrements. Un
  aperçu montre d'abord ce qui va changer. Si les mêmes éléments ont été modifiés depuis, Leazone refuse et dit lesquels.
- **Revenir à cet état** annule d'un coup tout ce qui a été fait après une modification : tout ou rien.
- Une annulation est elle aussi dans l'historique : annulez-la pour la refaire. Après une suppression (zone,
  enregistrement, étendue, réservation), le message propose aussi un bouton *Annuler*.

Dans l'historique : zones, zones secondaires et enregistrements manuels, redirecteurs, interfaces, VLAN, étendues, réservations, blocage, et
les réglages DNS, DHCPv6, blocage, modules et journaux. **Jamais** : les comptes, passkeys, jetons d'API, clés (DNSSEC,
TSIG), certificats, droits de copie des zones, règles de sécurité et mots de passe. Une annulation ne redonne donc jamais un accès retiré.

Bon à savoir :

- Une zone supprimée revient sans ses droits de copie (bouton *Transferts*).
- Une zone signée puis supprimée revient **sans signature** (ses clés ont été détruites) : retirez l'enregistrement DS du
  domaine parent ou réactivez DNSSEC. Les baux d'une étendue supprimée ne reviennent pas non plus.
- L'historique est gardé 90 jours (*Paramètres > Sauvegarde*), 5 000 modifications au plus. Une action de plus de
  5 000 lignes y figure sans son détail et ne s'annule pas. Quand il est plein (32 Mio), les plus gros changements
  d'enregistrements DNS perdent leur détail en premier ; les 1 000 derniers changements du reste de la configuration
  sont gardés, quel que soit le nombre de changements d'enregistrements.
- En HA, il est copié sur les deux nœuds ; une annulation se fait sur le primaire. Il n'est pas dans les sauvegardes, et
  une restauration empêche d'annuler ce qui a été fait avant elle.

## Haute disponibilité en 5 minutes

Deux nœuds Leazone (un conteneur par hôte) et un **témoin** sur un 3e hôte (petite VM, NAS, Raspberry Pi).

```text
   hôte 1 (dns1)            hôte 2 (dns2)            hôte 3
 ┌──────────────┐  7443  ┌──────────────┐         ┌─────────┐
 │ leazone      │◄──────►│ leazone      │         │ témoin  │
 │ primaire     │ mTLS   │ secondaire   │         │         │
 └──────┬───────┘        └──────┬───────┘         └────▲────┘
        └────────── 7443 ───────┴───────── 7443 ───────┘
        IP virtuelle 192.168.1.10 (portée par le primaire)
```

Tout se fait dans l'interface. La clé de cluster (32 octets aléatoires, elle authentifie les nœuds entre eux) est
créée par Leazone et ne quitte jamais les nœuds en clair.

1. **Deux serveurs Leazone** : installez Leazone sur l'hôte 1 et l'hôte 2 (« Installation », même compose
   `compose/single.yml`). Sur l'hôte 1, créez le compte administrateur. Sur l'hôte 2, **ne créez pas de compte** :
   laissez la page de premier démarrage ouverte.
   Avec une IP virtuelle : décommentez `- NET_ADMIN` sous `cap_add` dans `compose/single.yml` sur les deux hôtes,
   puis `docker compose -f compose/single.yml up -d`.
2. **Hôte 1, page *Cluster* > Créer un cluster** : adresse de ce serveur, adresse du second, témoin (IP du 3e hôte),
   IP virtuelle (facultatif). Leazone affiche le **code d'adhésion** (pour l'hôte 2) et la **commande du témoin**.
   Rien ne change encore.
3. **Le témoin** (hôte 3), dans un clone du dépôt :
   ```bash
   (umask 077; mkdir -p compose/secrets; rm -f compose/secrets/witness_key; echo 'lzw2-…' > compose/secrets/witness_key)
   chown 1000 compose/secrets/witness_key 2>/dev/null || sudo chown 1000 compose/secrets/witness_key
   ```
   ```bash
   docker compose -f compose/witness.yml up -d --force-recreate
   ```
   (les lignes exactes, avec la clé, sont dans la fenêtre de l'étape 2 ; bouton *Code d'adhésion et clé du témoin* pour
   les revoir). Seul l'utilisateur du conteneur (1000, ou `LEAZONE_UID`) peut lire ce fichier : avec cette clé, un
   compte de la machine pourrait se faire passer pour le témoin. Un fichier créé par une version antérieure était lisible
   par tous : refaites la commande.
4. **Hôte 1, *Activer le cluster*** : Leazone redémarre en mode cluster et devient primaire dès que le témoin répond.
5. **Hôte 2, page de premier démarrage > *Rejoindre un cluster*** : code d'installation (de `docker logs leazone`
   sur l'hôte 2) et code d'adhésion. L'hôte 2 redémarre, copie toute la configuration et les comptes du primaire,
   puis affiche la page de connexion : connectez-vous avec le compte de l'hôte 1.
6. La page **Cluster** montre le primaire, le secondaire et le témoin. Configurez tout sur le primaire (ou l'IP
   virtuelle) : le secondaire reçoit chaque modification, en lecture seule.

Sur chaque nœud, *Cluster > Réglages de ce nœud* permet de revoir le code d'adhésion, de modifier les adresses, le
témoin ou l'IP virtuelle (faites le même changement sur l'autre nœud), ou de **quitter le cluster** (le nœud redevient
seul et garde sa configuration).

Ports à ouvrir entre les hôtes : **TCP 7443** (nœuds ↔ nœuds, nœuds → témoin). N'ouvrez ce port **qu'entre ces hôtes** dans le
pare-feu : personne d'autre n'en a besoin. Leazone y limite les connexions (256 en tout, 32 par adresse, avec des places gardées
pour les nœuds connus), mais cela ne remplace pas le pare-feu.

Les deux hôtes doivent avoir **les mêmes noms d'interfaces** pour les VLAN servis en direct (ex : `eno1.20` des deux
côtés) : la configuration, répliquée, désigne les interfaces par leur nom. La page Cluster signale un VLAN présent sur
un seul nœud.

### Ce qui se passe en cas de panne

| Événement | Réaction |
|---|---|
| Le primaire ne répond plus (3 heartbeats manqués, 3 s par défaut) | Le secondaire demande le rôle au témoin ; le témoin l'accorde quand le bail du primaire a expiré (6 s) et si le secondaire a **toutes** les modifications validées. Il prend l'IP virtuelle (ARP gratuit) et sert tous les clients DHCP |
| Le lien entre les deux nœuds est coupé, les deux voient le témoin | Le primaire garde son bail, le secondaire ne peut pas le prendre : **jamais deux primaires** |
| Le primaire perd tout le réseau | Il redevient secondaire de lui-même (plus de quorum) avant que le témoin ne donne le rôle à l'autre |
| Le primaire est figé (disque ou base de données qui ne répond plus) | Il rend son rôle et l'IP virtuelle de lui-même avant que l'autre nœud ne le prenne, puis revient quand la base répond de nouveau |
| Leazone s'arrête brutalement ou se bloque entièrement sur le primaire, l'hôte tourne encore | L'hôte retire l'IP virtuelle tout seul après environ 4 secondes (5 au plus, réglages par défaut) : elle a une durée de vie courte, que Leazone prolonge sans arrêt. `ip addr` affiche donc un `valid_lft` de quelques secondes : c'est normal |
| Coupure de courant sur les deux nœuds | Les deux reviennent et l'un d'eux reprend le rôle : le témoin ne connaît que les modifications déjà écrites sur le disque |
| Le témoin ne répond plus, ou ne peut plus écrire (disque plein ou en lecture seule) | Le primaire garde son rôle tant que l'autre nœud répond, avec une alerte et la raison sur la page Cluster. Réparez le témoin : d'ici là, si un nœud tombe, l'autre ne peut pas être primaire |
| L'ancien primaire revient | Toujours **secondaire d'abord**, resynchronisation, puis retour à son rôle (auto après 5 min par défaut, ou bouton *Rebasculer*). S'il ne joint pas le témoin, il reste secondaire : ouvrez le TCP 7443 vers le témoin |
| Modification faite sur un primaire juste avant qu'il soit coupé, jamais transmise | Rien n'est perdu en silence : elle apparaît dans *Cluster > Conflits*, avec *Réappliquer* / *Ignorer* |

Mesuré dans les tests Docker : promotion du secondaire **4 s** après l'arrêt du primaire, DNS de nouveau servi
sur l'IP virtuelle 4,3 s après la panne.

### Le témoin : conteneur ou IP à pinger

| Témoin | Protection |
|---|---|
| Conteneur témoin (`https://<ip>:7443`, ou `https://[<ipv6>]:7443`) | **Complète** : jamais deux primaires, et un nœud en retard ne peut pas devenir primaire |
| Ping de 1 à 3 IP (`ping:<ip1>,<ip2>`, ex : la passerelle et un NAS) | **Partielle** : un nœud dont **aucune** IP ne répond se met de côté (une IP en panne ne bloque pas la bascule). Mais si seul le lien entre les deux nœuds coupe, les deux peuvent devenir primaires : pinguer plus d'adresses, ou l'autre nœud, n'y change rien (un ping ne choisit pas entre les deux). Le DHCP reste sûr (chaque nœud ne donne que ses propres adresses) ; les modifications faites des deux côtés finissent en conflits |
| Aucun | Pas de bascule automatique : bouton *Promouvoir ce nœud* sur la page Cluster |

Avec un ping, un primaire qui ne voit plus ni l'autre nœud ni aucune IP rend son rôle et l'IP virtuelle au bout de 5 heartbeats
environ (5 s par défaut), et revient de lui-même avec le réseau. Donnez donc plusieurs IP qui répondent toujours : si l'autre
nœud est arrêté et que la seule IP indiquée l'est aussi, la configuration est en lecture seule et l'IP virtuelle absente.
En DHCP actif-passif, seuls les baux en cours sont alors renouvelés.
Tant que les deux nœuds se voient, l'état des IP ne change rien. *Promouvoir ce nœud* reste possible.

Sans témoin, après une promotion à la main suivie d'une coupure de courant sur les deux nœuds, aucun ne devient primaire
seul : le nœud préféré attend, car l'autre a des modifications plus récentes. Utilisez *Promouvoir ce nœud* sur celui qui était
primaire (la version de configuration la plus haute sur la page Cluster).

### Clé du témoin

Le témoin ne reçoit **pas** la clé de cluster mais une clé dérivée à sens unique (`lzw2-…`, ou `lzw1-…` avant le passage à P-384, affichée par la page
Cluster, ou `docker exec leazone /leazone cluster witness-key` sur un nœud lancé ; fichier `compose/secrets/witness_key`). Avec elle, il peut accorder le rôle de primaire, mais ni se faire passer pour un nœud,
ni lire la configuration ou les secrets répliqués. Chaque nœud ne parle qu'en son nom : son identité est celle de
son certificat.

La clé donnée au témoin contient aussi la clé **publique** des nœuds : il ne répond qu'à eux, et une copie de sa clé ne
suffit pas pour demander ou bloquer le rôle de primaire. Celui qui contrôle la machine du témoin, ou qui répond à son
adresse avec sa clé, peut toujours refuser ce rôle : c'est l'arbitre. Protégez cette machine comme les nœuds.

**Témoin installé en version 1.8.0 ou avant** : sa clé n'a pas cette partie. Il continue de fonctionner, mais la page
Cluster du primaire l'affiche « non protégé ». Mettez à jour les deux nœuds, puis le témoin
(`docker compose -f compose/witness.yml pull`), et refaites sur sa machine les commandes de l'étape 3 avec la nouvelle clé.
Pas avant : un témoin en 1.8.0 refuse la nouvelle clé, et un témoin qui l'a refuse un nœud en 1.8.0 (aussi en cas de
retour à cette version : remettez alors l'ancienne clé, la partie avant le point).

**Nouveau cluster, même témoin** : refaites l'étape 3 avec la nouvelle clé. Le témoin voit que la clé est celle d'un autre
cluster et repart de zéro.

**Si les deux nœuds affichent** « ce nœud n'a pas toutes les modifications validées », effacez la mémoire du témoin, puis
relancez-le. Cela arrive :

- avec la **même** clé, mais des nœuds réinstallés sur une base vide ou plus ancienne ;
- après une coupure de courant sur les deux nœuds, en version 1.9.1 ou avant ;
- avec un témoin en 1.9.0 ou avant, mis à jour et donné à un autre cluster en même temps : sa mémoire ne dit pas encore à quel
  cluster elle correspond.

```bash
docker compose -f compose/witness.yml down -v
```
```bash
docker compose -f compose/witness.yml up -d
```

La clé de cluster est étirée par Argon2id (64 Mio, une fois au démarrage). Créée par l'interface, elle fait 32 octets
aléatoires ; elle est rangée dans la base de chaque nœud, chiffrée par sa clé maître (`/data/keys`). Le code
d'adhésion la contient : ne le partagez pas.

### Changer la clé du cluster

À faire si quelqu'un a pu voir la clé ou le code d'adhésion, ou si une des machines est perdue ou volée. Sur le primaire :
*Cluster > Clé du cluster > Changer la clé*. Il faut les deux nœuds **et** le témoin en version 1.11.0 ou plus.

- Leazone crée la clé et l'envoie lui-même à l'autre nœud et au témoin. DNS, DHCP, IP virtuelle et rôle de primaire ne sont pas
  coupés.
- Pendant le changement, l'ancienne et la nouvelle clé marchent. L'ancienne est refusée quand tous ont confirmé la nouvelle. Un nœud
  ou un témoin arrêté au milieu ne bloque rien : la suite se fait à son retour, même si le primaire a changé.
- *Annuler le changement* est possible tant que la nouvelle clé n'est pas en service (étape 1).
- **Ensuite, mettez la nouvelle clé dans le fichier du témoin** (commandes de *Code d'adhésion et clé du témoin*). Le témoin garde
  la nouvelle clé dans ses données, mais ne peut pas modifier son fichier. La page Cluster le rappelle tant que ce n'est pas fait.

**Si un membre ne répond plus** (une seule des deux cases à la fois) :

| Case | Conséquence |
|---|---|
| *Sans l'autre nœud* (il doit être arrêté) | Il ne peut plus revenir. Réinstallez-le avec des données vides et le nouveau code d'adhésion. Sans conteneur témoin, laissez-le arrêté d'ici là : rallumé, il pourrait se croire seul et devenir primaire |
| *Sans le témoin* | Donnez-lui la nouvelle clé à la main (étape 3). Il repart alors de zéro : le rôle de primaire est repris après quelques secondes, pendant lesquelles l'IP virtuelle peut être absente |

**À savoir** :

- La nouvelle clé passe par le réseau, protégée par l'ancienne. Si l'ancienne a fui **et** que le réseau entre les machines n'est pas
  sûr, arrêtez l'autre nœud, faites le changement *sans l'autre nœud*, puis réinstallez-le avec le nouveau code d'adhésion.
- Seule la clé du cluster change. Si une machine a été volée, changez aussi les mots de passe, les jetons d'API, les clés TSIG et les
  autres secrets enregistrés dans Leazone.
- Une clé créée en version 1.13.1 ou avant fait des certificats Ed25519. La changer passe le cluster à P-384 : la nouvelle clé
  commence par `lzk2-` et celle du témoin par `lzw2-`. Une version plus ancienne ne les comprend pas : un témoin ancien refuse la sienne, un
  nœud ancien refuse le code d'adhésion. **Avant de revenir à une version 1.13.1 ou plus ancienne**, il faut donc ramener les
  deux nœuds en même temps, et donner au témoin la clé affichée par un nœud dans cette version.
- Un nœud remis depuis une ancienne copie de son disque a l'ancienne clé : réinstallez-le avec le code d'adhésion.
- Clé réglée par `LEAZONE_CLUSTER_KEY_FILE` : l'interface ne peut pas la changer. Créez-la avec `leazone cluster gen-key`. Mettez la même nouvelle clé dans le fichier des
  deux nœuds et redémarrez-les ensemble, puis donnez sa clé au témoin (étape 3, avec `leazone cluster witness-key` sur un nœud).
  D'ici là, la configuration est en lecture seule et l'IP virtuelle peut être absente.

### DHCP en HA

- **Load-balancing** (par défaut) : chaque client est servi par un seul nœud selon le hachage de sa MAC ou de son
  identifiant client (RFC 3074), environ 50/50. Chaque nœud ne donne de **nouvelles** adresses que dans sa moitié de la plage,
  et chaque bail est envoyé à l'autre nœud **avant** l'accusé de réception au client. Un même bail ne peut donc jamais
  être donné à deux clients, même si les nœuds sont coupés l'un de l'autre.
- Quand l'autre nœud ne confirme pas, un bail sur une adresse de **sa** moitié n'est pas prolongé : le client garde sa fin
  actuelle, puis reçoit une autre adresse. Sans témoin en conteneur, un nœud resté seul longtemps ne dispose donc que de
  sa moitié de la plage : prévoyez-la assez grande.
- Un bail libéré pendant que les nœuds sont coupés l'un de l'autre reste réservé à son appareil jusqu'à sa fin prévue, ou
  jusqu'à ce que l'autre nœud le sache : l'autre peut encore l'accepter. Un nœud qui sert toute la plage le redonne aussitôt.
- Deux réponses différentes des nœuds au même client : le bail le plus long est gardé. Mettez les nœuds à l'heure (NTP) :
  avec plus de 10 s d'écart, le plus court peut l'emporter.
- Quand le témoin confirme que l'autre nœud est en panne, le survivant sert tous les clients et toute la plage.
- Un client qui attend depuis 5 s ou plus (l'autre nœud redémarre, par exemple) est servi par n'importe quel nœud,
  toujours dans la moitié de plage de ce nœud.
- **Actif/passif** (*Cluster > Paramètres*) : seul le primaire répond.
- Relais : mettez les **deux** nœuds en `ip helper-address`.

### Passkeys et HTTPS en HA

Utilisez **le même nom** pour les deux nœuds (celui de l'IP virtuelle, ou nginx devant l'IP virtuelle) : l'adresse
publique (*Paramètres > Général*) est commune aux deux nœuds. Une passkey est liée à un nom : avec un nom par nœud, elle ne marcherait plus après une bascule.
Le certificat importé est répliqué (chiffré) sur les deux nœuds.

**Une passkey pour chaque nœud et l'IP virtuelle** (pour ouvrir aussi le secondaire, en lecture) : dans
*Paramètres > Sécurité*, mettez le domaine commun dans *RP ID WebAuthn* (ex. `mondomaine.lan`) et la liste des
adresses dans *Adresses des passkeys* (ex. `https://dns1.mondomaine.lan:8443`, `https://dns2.mondomaine.lan:8443`,
`https://dns.mondomaine.lan:8443`). Mettez ces noms dans le certificat (Let's Encrypt : un nom par ligne). Les
passkeys créées avant ce changement ne marchent plus : reconnectez-vous avec un code TOTP ou un code de secours,
puis recréez votre passkey. Seules les adresses de la liste sont acceptées (pas tous les sous-domaines).

### Mise à jour sans coupure

Leazone regarde une fois par jour sur GitHub si une nouvelle version existe (seule la version installée est
envoyée, dans l'en-tête `User-Agent`). Les administrateurs le voient en bas du menu. Pour couper cette vérification
(serveur sans accès à Internet) : *Paramètres > Général > Mises à jour*.

1. Mettez à jour le **secondaire** :
   ```bash
   docker compose -f compose/single.yml pull
   ```
   ```bash
   docker compose -f compose/single.yml up -d
   ```
   Pendant que les versions diffèrent, la configuration est **en lecture seule** (bandeau orange) ; DNS, DHCP et baux
   continuent d'être servis et synchronisés.
2. Mettez à jour le **primaire** de la même façon. Le secondaire prend le relais pendant le redémarrage, puis le
   nœud 1 reprend son rôle.
3. Les deux nœuds ont la même version : la configuration redevient modifiable.

Deux versions trop éloignées (version majeure différente, ou plus d'une version mineure d'écart) refusent de se
synchroniser, avec un message clair sur la page Cluster : mettez-les à jour l'une après l'autre.

**Changement de protocole de cluster (ex : passage au protocole 2.0)** : les deux versions ne peuvent plus se
parler du tout (certificats différents). La mise à jour sans coupure n'est pas possible : mettez à jour **les 3
hôtes ensemble** (témoin, puis nœud 1, puis nœud 2, `pull` puis `up -d` sur chacun, à la suite). Pendant les
quelques secondes où les versions diffèrent, aucun nœud ne peut devenir primaire à tort : un nœud qui voit l'autre
refuser ses certificats reste « incompatible » (pas de nouvelle adresse DHCP, pas de prise de rôle), et un primaire
qui perd le témoin redevient secondaire. La configuration est en lecture seule et l'IP virtuelle peut manquer
jusqu'à ce que les 3 hôtes soient à jour.

---

## Comptes et sécurité

- **Mots de passe** : 12 caractères au moins. Un mot courant, une suite de touches ou une répétition, même avec quelques chiffres
  autour, est refusé. Les mots de passe déjà en place continuent de marcher.
- **Rôles** : `admin` (tout), `operator` (baux, réservations, enregistrements DNS ; pas le module de blocage),
  `readonly` (lecture seule).
- **MFA** : passkeys (YubiKey, Windows Hello, Touch ID, Face ID, gestionnaires de mots de passe) ou TOTP
  (Google Authenticator, Aegis, Bitwarden…). Règles dans *Paramètres > Sécurité*.
- **Actions sensibles** (supprimer un utilisateur, changer la sécurité, importer un certificat…) : Leazone redemande
  une passkey ou un code TOTP si la dernière vérification date de plus de 5 minutes.
- **Blocage** : 5 échecs sur un compte depuis une même IP, 25 sur un compte au total, ou 20 depuis une IP →
  blocage 1 min, doublé à chaque nouvel échec (max 1 h). En IPv6, 100 échecs depuis un même réseau /64 le bloquent 1 min.
  Le compteur d'une IP baisse avec le temps (1 échec oublié toutes les 72 min, tous après 24 h sans échec) : quelques fautes
  de frappe par jour derrière une adresse partagée ne bloquent personne.
  Une adresse connectée dans les dernières 24 h n'est bloquée que par ses propres échecs : un inconnu ne bloque donc pas
  votre compte sur votre poste habituel.
  Au plus 4 vérifications de mot de passe en même temps (4 par IP) : au-delà, « réessayez dans quelques secondes ».
- **Ajouter une passkey, un TOTP ou un jeton** demande une confirmation récente : passkey/TOTP, ou le mot de passe
  pour un compte qui n'a encore aucun facteur. Après le passage à « passkey seulement », un compte qui n'a qu'un TOTP
  doit donner un code TOTP avant d'enregistrer sa passkey. « Passkey seulement » est refusé si les passkeys ne marchent pas à
  l'adresse que vous utilisez, ou si aucun administrateur actif n'en a une : ajoutez d'abord la vôtre dans *Mon compte*.
- **Jetons d'API** (*Mon compte > Jetons*) : `Authorization: Bearer lz_…`. Un jeton « lecture » ne fait que des GET,
  et un jeton n'a jamais plus de droits que son propriétaire. Il est révoqué si le rôle change ou si le compte est
  désactivé, et refusé tant que le propriétaire n'a pas le second facteur exigé par la politique. 50 jetons par compte.
  - *Adresses autorisées* : le jeton est refusé depuis une autre adresse (et le refus est écrit dans l'audit). À remplir dès que
    le script tourne sur une machine à adresse fixe.
  - Un nœud en version 1.9.5 ou avant refuse ces jetons limités : mettez les deux nœuds à jour avant d'en créer.
- **Accès ouverts** : *Utilisateurs* montre aux administrateurs les jetons et les sessions de tous les comptes, avec un bouton pour les
  retirer. *Mon compte > Sessions* permet de fermer toutes ses autres sessions d'un coup.
- **Audit** : journal chaîné et signé (clé dérivée de la clé de données, partagée en HA). Conservation réglable dans
  *Paramètres > Sécurité* (365 jours par défaut, 1 million d'entrées au maximum). Les refus venant de clients non connectés
  sont limités à 500 par heure, les suivants sont seulement comptés (`suppressed`). Un compte fait au plus 50 000 modifications
  d'affilée, puis autant par jour. Une alerte part quand le journal est rempli à 90 %. La tête de chaîne est écrite chaque heure dans les journaux du
  conteneur (`audit chain head`) : gardez ces journaux, ils révèlent une suppression des dernières lignes.
  Filtres : texte, type d'action, résultat, nœud et dates.
- **API** : spec OpenAPI sur `/api/v1/openapi.json` (source : [api/openapi.yaml](api/openapi.yaml)).
  Les listes d'enregistrements, de baux et de réservations acceptent `q` (recherche), `limit` et `offset`, et donnent `total`.
  En DHCPv6, seule la liste des baux accepte `q`, sans `limit`, `offset` ni `total`.

### Chiffrement post-quantique

Une copie du trafic faite aujourd'hui pourrait être déchiffrée plus tard par un ordinateur quantique. Leazone protège
l'**échange de clés** avec une méthode hybride (`X25519MLKEM768`), sans réglage :
- **interface web, DoT et DoH** : dès que le navigateur ou l'appareil la connaît (TLS 1.3 seulement) ;
- **lien entre les nœuds et avec le témoin** : toujours, une connexion « classique » est refusée ;
- **redirecteurs DoT et DoH, sauvegarde SFTP** : si le serveur d'en face la connaît.

Ailleurs, si l'autre côté ne la connaît pas, la connexion se fait quand même, en « classique ». L'interface montre lequel est utilisé :
*Paramètres > HTTPS* (votre connexion), *Cluster* (autre nœud et témoin) et *Redirecteurs*. Derrière un reverse proxy, c'est
le proxy qui doit la proposer.

Limite : les **signatures** (certificats, DNSSEC, passkeys) sont encore classiques. Une copie du trafic ne suffit pas pour les attaquer.

### Passer à P-384

Le NIST a déprécié fin 2026 les signatures sur des courbes de moins de 384 bits (P-256, Ed25519) et les interdit après fin 2027.
Leazone utilise **P-384** pour tout ce qu'il crée. P-384 et RSA (2048 bits ou plus) sont acceptés jusqu'à fin 2028, puis dépréciés, et
interdits après fin 2032 : P-384 est une étape avant les signatures post-quantiques
([calendrier du NIST](https://csrc.nist.gov/projects/crypto-transitions/timelines)).

Ce qui existait avant la mise à jour se change ainsi :

| Quoi | Où le voir | À faire |
|---|---|---|
| Clé du cluster (nœuds et témoin) | *Cluster > Clé du cluster* | Mettez à jour les deux nœuds et le témoin, puis **Changer la clé** (« Changer la clé du cluster ») |
| Zone signée (DNSSEC) | *DNSSEC* > la zone | **Passer à P-384** (« DNSSEC : signer vos zones ») |
| Certificat Let's Encrypt | *Paramètres > HTTPS*, « Type de clé » | Rien : fait au prochain renouvellement, ou tout de suite avec une nouvelle demande |
| Certificat auto-signé | *Paramètres > HTTPS*, « Type de clé » | Rien : fait au prochain renouvellement |
| Certificat importé | *Paramètres > HTTPS*, « Type de clé » | Importez-en un avec une clé P-384, ou RSA 3072 |
| Clé du serveur SFTP | Votre serveur SFTP | Retirez ses clés P-256 et Ed25519 s'il en a une autre, puis **Tester** et confirmez la nouvelle empreinte |
| Votre clé privée SFTP | *Paramètres > Sauvegarde > Copies hors du serveur* | Créez une clé P-384 ou RSA 3072, puis remplacez l'ancienne |

*Paramètres > HTTPS* vous prévient si la clé du certificat est en P-256 ou Ed25519.

Ce que Leazone ne décide pas seul :
- **Passkey** : Leazone demande P-384 en premier, mais l'appareil choisit. Beaucoup ne connaissent que P-256, qui reste accepté.
- **Serveur SFTP** : au premier test, Leazone prend la meilleure clé du serveur (P-384, puis RSA). Une clé déjà confirmée est gardée.
- **Fournisseur SSO** : la clé de signature se choisit chez lui.
- **Zones DNSSEC des autres** : les signatures P-256 et Ed25519 sont toujours vérifiées, sinon ces zones perdraient leur protection.

### Connexion unique (SSO, OpenID Connect)

*Paramètres > Connexion unique (SSO)* ajoute un bouton « Se connecter avec … » à la page de connexion. Il faut d'abord
une adresse publique en `https://` (*Paramètres > Général*) : le fournisseur y renvoie les utilisateurs, et la connexion
doit partir de cette adresse.

1. Copiez l'**adresse de retour** affichée (`https://<adresse publique>/api/v1/auth/sso/callback`) dans l'application
   créée chez le fournisseur.
2. Saisissez l'adresse du fournisseur (*issuer*), l'identifiant client et le secret, puis **Tester** et **Enregistrer**.
   Un fournisseur signé par une autorité interne demande le certificat de cette autorité (PEM).
3. Chacun lie son compte dans *Mon compte > Profil*, une seule fois.

| Fournisseur | Adresse (issuer) | À régler chez le fournisseur |
| --- | --- | --- |
| **Authentik** | `https://auth.mondomaine.lan/application/o/<slug>/` (avec le `/` final) | Fournisseur *OAuth2/OpenID*, client confidentiel, adresse de retour *strict*, et une **clé de signature** (sans elle, les jetons sont refusés). Groupes : champ `groups`, déjà dans la portée `profile`. |
| **Keycloak** | `https://auth.mondomaine.lan/realms/<royaume>` (sans `/` final) | Client *OpenID Connect*, *Client authentication* activé, *Standard flow*. Groupes : mapper *Group Membership*, champ `groups`, *Full group path* désactivé, *Add to ID token* activé. |
| **Entra ID** | `https://login.microsoftonline.com/<ID du locataire>/v2.0` | Inscription d'application, plateforme *Web*, un secret client (sa **valeur**). *Configuration du jeton* : champ facultatif `auth_time`, et `groups` si vous donnez les rôles par groupe (Entra envoie l'**identifiant** du groupe, pas son nom). |
| **Google Workspace** | `https://accounts.google.com` | Client OAuth *Application Web*, écran de consentement *interne*. Google ne donne pas les groupes : pas de rôle par groupe. |

- **Comptes** : un compte existant n'est jamais relié par son nom ou son e-mail. La création automatique est désactivée
  par défaut ; activée, le rôle vient des groupes, et un nom déjà pris est refusé. Un compte créé ainsi n'a pas de mot de
  passe (« Réinitialiser le mot de passe » lui en donne un). La page ne dit pas pourquoi un nom est refusé (le journal
  d'audit, si), et la même identité ne peut pas en essayer un autre. Une identité dissociée de son compte n'en reçoit pas
  un second. Dans les deux cas, liez-la depuis *Mon compte*, ou cliquez sur **Autoriser** dans la page des réglages SSO.
- **Retirer un accès** : désactivez le compte dans Leazone (ses sessions se ferment, ses jetons d'API ne marchent plus).
  Le retirer seulement chez le fournisseur bloque les prochaines connexions, pas les sessions ni les jetons existants. Avec
  la création automatique, un compte supprimé serait créé à nouveau à la connexion suivante.
- **Double authentification** : par défaut, la passkey ou le TOTP de Leazone reste demandé. « Le fournisseur fait déjà la
  double authentification » le supprime : la sécurité de Leazone est alors celle du fournisseur. Leazone demande quand même
  son second facteur si le jeton montre une connexion sans second facteur (`amr`, `acr`). Avec Keycloak, qui répond
  `acr=0` quand il réutilise une session ouverte, configurez les niveaux (*ACR to LoA mapping*) et indiquez les valeurs acceptées.
- **Actions sensibles** : un compte sans passkey ni TOTP se reconnecte chez le fournisseur, qui doit prouver que la
  connexion est récente (`auth_time`). Google ne le permet pas : gardez une passkey ou un TOTP dans Leazone.
- **Fournisseur en panne** : les mots de passe et les passkeys marchent toujours, et il reste toujours au moins un
  administrateur actif avec un mot de passe. Exception : si le fournisseur fait la double authentification et que le compte
  lié n'a ni passkey ni TOTP dans Leazone, son mot de passe seul ne suffit pas. Gardez une passkey ou un TOTP sur un compte
  administrateur, sinon utilisez `reset-mfa` ci-dessous.
- **SSO désactivé, fournisseur changé ou compte dissocié** : les sessions ouvertes par le fournisseur se ferment, et les
  jetons d'API créés depuis elles sont révoqués.
- **Réinitialiser** le MFA ou le mot de passe d'un compte le dissocie aussi du fournisseur (sauf s'il n'avait pas de mot de
  passe) : il devra lier son compte à nouveau.
- **Haute disponibilité** : les réglages et les liaisons sont répliqués. Une connexion commencée juste avant une bascule est
  à recommencer. Sur le nœud secondaire, un compte déjà lié peut se connecter ; lier un compte demande le primaire.
- Se déconnecter de Leazone ne déconnecte pas du fournisseur.

### Commandes de secours

Elles passent par un socket local du conteneur : il faut un accès à l'hôte. En HA, lancez-les sur le **primaire** : le
secondaire les refuse et donne son nom. Si aucun primaire ne répond, le changement est fait sur ce nœud seulement ; une
fois le cluster rétabli, relancez la commande sur le primaire.

```bash
docker exec -it leazone /leazone admin reset-mfa <utilisateur>
```

```bash
docker exec -it leazone /leazone admin reset-password <utilisateur>
```

```bash
docker exec -it leazone /leazone admin reset-ui-allowlist
```

```bash
docker exec -it leazone /leazone admin setup-code
```

(`setup-code` : code du premier démarrage, tant que le compte administrateur n'existe pas.)

---

## Configuration

**Tout se règle dans l'interface web.** Le compose n'a besoin d'aucune variable.

| Réglage | Où |
|---|---|
| Compte administrateur | Page de premier démarrage (code d'installation de `docker logs leazone`) |
| Adresse publique, reverse proxies de confiance, niveau des journaux | *Paramètres > Général* (communs aux nœuds d'un cluster, sans redémarrage) |
| Port de l'interface web | *Paramètres > Général > Ce serveur* (propre à chaque nœud, redémarrage automatique) |
| Sauvegardes automatiques et leur mot de passe | *Paramètres > Sauvegarde* |
| Haute disponibilité (clé de cluster, adresses, témoin, IP virtuelle) | *Cluster* (propre à chaque nœud) |

Les réglages communs sont dans la base (répliquée en HA) ; ceux d'un nœud restent dans sa base, jamais copiés.
Les secrets (mot de passe des sauvegardes, clé de cluster) y sont chiffrés.

Variables encore utiles (facultatives, dans `compose/.env`) : `LEAZONE_IMAGE`, `LEAZONE_UID` / `LEAZONE_GID`, `TZ`.

**Variables de secours ou d'automatisation** : elles passent **avant** l'interface, qui montre alors le réglage en
lecture seule (« réglé par LEAZONE_… »).

| Variable | Rôle |
|---|---|
| `LEAZONE_HTTP_LISTEN` | Adresse de l'interface (ex : `:9443`), si le port réglé dans l'interface ne marche pas |
| `LEAZONE_PUBLIC_URL`, `LEAZONE_TRUSTED_PROXIES`, `LEAZONE_LOG_LEVEL` | Comme *Paramètres > Général* |
| `LEAZONE_ADMIN_USER` + `LEAZONE_ADMIN_PASSWORD_FILE` | Créer le premier compte sans la page de premier démarrage (installation automatisée) |
| `LEAZONE_BACKUP_PASSWORD_FILE` | Mot de passe des sauvegardes automatiques |
| `LEAZONE_CLUSTER_KEY_FILE`, `LEAZONE_CLUSTER_ADDR`, `LEAZONE_CLUSTER_PEERS`, `LEAZONE_CLUSTER_LISTEN`, `LEAZONE_WITNESS`, `LEAZONE_VIP`, `LEAZONE_VIP_INTERFACE`, `LEAZONE_NODE_NAME`, `LEAZONE_PREFERRED_ROLE` | HA sans l'interface (installation automatisée). Préférez la page *Cluster* : une seule de ces variables rend la HA non modifiable dans l'interface |
| `LEAZONE_WITNESS_KEY_FILE` | Clé du témoin (conteneur `leazone witness` seulement) |
| `LEAZONE_LOG_FORMAT` | Format de `docker logs` : `text` (défaut) ou `json` |
| `LEAZONE_DOT_PORT` | Port du DNS chiffré par TLS (853) |
| `LEAZONE_DNS_PORT` / `LEAZONE_DHCP_PORT` / `LEAZONE_DHCP6_PORT` | Ports DNS, DHCP et DHCPv6 (tests seulement) |
| `LEAZONE_DATA_DIR` / `LEAZONE_LOG_DIR` / `LEAZONE_CONFIG_DIR` | Dossiers (`/data`, `/logs`, `/config`) |

Les secrets ne se passent **que** par fichier (`LEAZONE_*_FILE`). Les mêmes réglages peuvent aussi être écrits dans
`/config/leazone.yaml` (`public_url`, `trusted_proxies`, `http_listen`, `log_level`…), avec la même priorité.

**Mise à jour d'une installation qui utilisait ces variables** : elles restent prises en compte. Au premier démarrage
de cette version, Leazone copie leurs valeurs dans la base : vous pouvez ensuite les retirer de `compose/.env` sans
rien perdre.

---

## Mises à jour

Images publiées : `ghcr.io/prohand/leazone` pour amd64 et arm64 (Raspberry Pi 4/5, serveurs ARM), avec les tags
`1.2.3`, `1.2` et `latest`. Chaque image a son SBOM (liste des composants) et est **signée** (cosign, sans clé,
par GitHub Actions). Vérifier avant de déployer :

```bash
cosign verify ghcr.io/prohand/leazone:1.2.3 --certificate-identity https://github.com/prohand/leazone/.github/workflows/release.yml@refs/heads/main --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Cette vérification n'accepte que les images publiées depuis `main`. Une image construite depuis une autre branche ou un tag
porte une autre identité et est refusée, même si elle est signée.

> **Pour qui publie le projet** : *Actions > Release > Run workflow*, branche `main`. Le workflow crée le tag lui-même ;
> pousser un tag ne publie rien. Protégez `main` (*Settings > Rules > Rulesets*) : qui peut y pousser peut publier.

Pour suivre les correctifs sans changer de version mineure, mettez `LEAZONE_IMAGE=ghcr.io/prohand/leazone:1.2` dans `compose/.env`.

Au démarrage, Leazone met la base à jour tout seul, **après** en avoir fait une copie dans `/data/backups/`
(5 dernières gardées).

```bash
docker compose -f compose/single.yml pull
```

```bash
docker compose -f compose/single.yml up -d
```

Revenir à une version précédente : avec la **nouvelle** image, nœud arrêté, ramenez la base au schéma attendu par
l'ancienne version (`leazone version` affiche le schéma), puis lancez l'ancienne image :

```bash
docker compose -f compose/single.yml run --rm leazone migrate down --to 1
```

En HA, suivez « Mise à jour sans coupure » plus haut.

---

## Dépannage

**Le conteneur ne démarre pas : « n'est pas accessible en écriture pour l'UID … »**
Vous avez changé `LEAZONE_UID`/`LEAZONE_GID`. Donnez les volumes à ce compte :

```bash
docker run --rm -v leazone_leazone-data:/d -v leazone_leazone-logs:/l alpine chown -R 1001:1001 /d /l
```

**« le port de l'interface web … est déjà utilisé »**
Un autre service écoute sur ce port. Ajoutez `LEAZONE_HTTP_LISTEN=:9443` dans `compose/.env`, relancez
(`docker compose -f compose/single.yml up -d`), puis réglez le port voulu dans *Paramètres > Général > Ce serveur*
et retirez la variable.

**Je n'ai plus le code d'installation**
`docker exec leazone /leazone admin setup-code`, ou redémarrez le conteneur : un nouveau code s'affiche dans
`docker logs leazone`.

**Port 53 déjà pris (systemd-resolved, dnsmasq…)**
La page *Interfaces* affiche l'erreur en rouge sous l'interface concernée (« le port 53 est déjà utilisé sur … »).
Leazone n'écoute que sur les IP choisies, donc pas sur `127.0.0.53` : pas de conflit avec systemd-resolved dans le cas normal.
Si un service écoute sur toutes les adresses (`0.0.0.0:53`), trouvez-le :

```bash
sudo ss -lntup | grep ':53 '
```

Pour systemd-resolved : `DNSStubListener=no` dans `/etc/systemd/resolved.conf`, puis `systemctl restart systemd-resolved`.
Leazone réessaie tout seul toutes les 20 secondes : pas besoin de le redémarrer.

**Le blocage ne bloque rien**
- *Paramètres > Modules* : le module est-il actif ? *Blocage* : pas de pause en cours ?
- *Listes* : nombre d'entrées > 0 et pas d'erreur en rouge (le conteneur doit pouvoir sortir en HTTPS).
- *Tester un domaine* avec l'IP du client : « Le blocage ne s'applique pas à ce client » = une règle *Où bloquer*.
- Le navigateur garde ses propres réponses en cache quelques minutes, et certains utilisent leur propre DNS (DoH) :
  désactivez « DNS sécurisé » dans le navigateur.

**DNSSEC : tous les domaines répondent SERVFAIL**
La validation est active mais le redirecteur supprime les signatures, ou l'heure du serveur est fausse
(les signatures ont une date de validité). Vérifiez l'heure (`timedatectl`), changez de redirecteur ou
désactivez la validation.

**Un VLAN n'apparaît pas dans *Interfaces***
- Vérifiez sur l'hôte : `ip -d link show` doit montrer l'interface (ex : `eno1.20`, `vlan protocol 802.1Q id 20`).
- Le conteneur doit être en `network_mode: host` (sinon il ne voit que ses propres interfaces).
- Le module noyau `8021q` doit être chargé : `sudo modprobe 8021q`.
- Sans IP sur le VLAN, Leazone le voit mais ne peut pas y écouter : ajoutez une adresse dans netplan.

**Le DHCP ne répond pas**
- *Étendues* affiche un bandeau rouge si le port 67 est pris (`dnsmasq`, `isc-dhcp-server`, `kea`…) :
  `sudo ss -lunp | grep ':67 '`, puis arrêtez ce service.
- Mode direct : l'étendue doit avoir son *Interface*, **et** le DHCP doit être activé sur cette interface (*Interfaces*).
- Mode relais : *Relais* activé sur l'étendue, et l'adresse du relais (giaddr) dans le réseau de l'étendue
  (sinon ajoutez-la dans *agents relais supplémentaires*). Si le relais envoie depuis une autre adresse que giaddr et
  que *Journaux > DHCP* le dit refusé, ajoutez aussi l'adresse indiquée. Le pare-feu de l'hôte doit laisser passer UDP 67.
- Le conteneur doit être en `network_mode: host` pour recevoir les broadcasts.

**Le DNS ne répond pas aux clients d'un autre réseau**
Les noms locaux répondent à tous. Pour les noms externes, ajoutez le réseau des clients dans
*Paramètres > DNS > réseaux autorisés pour la récursion* (sinon réponse REFUSED).

**Les passkeys sont refusées ou le bouton est grisé**
- Ouvrez l'interface par un **nom de domaine**, pas par une IP.
- Le certificat doit être **de confiance** pour le navigateur (pas l'auto-signé).
- Derrière nginx (*Paramètres > Général*) : l'adresse publique doit être exactement l'URL du navigateur, et les
  proxies de confiance l'IP de nginx.
- Avec une adresse publique, les passkeys ne marchent qu'à cette adresse exacte, port compris (sauf *Adresses des passkeys*).
- Si vous avez réglé un RP ID (*Paramètres > Sécurité*) : sans adresse publique, le nom du navigateur doit être
  exactement ce domaine ; pour un sous-domaine (RP ID parent), réglez l'adresse publique sur l'adresse de l'interface.
- Une passkey est liée au nom : si vous changez de nom, il faut en enregistrer une nouvelle.

**Le cluster ne se forme pas (page Cluster : nœud « hors ligne »)**
- TCP 7443 doit être ouvert entre les nœuds et vers le témoin (`nc -vz <ip> 7443`).
- La clé de cluster doit être **identique** sur les deux nœuds (même code d'adhésion), et le témoin doit avoir la
  clé du témoin qui en est dérivée (sinon : « certificat de cluster refusé »). Les 3 hôtes doivent avoir le même
  protocole de cluster (`leazone version`).
- *Cluster > Réglages de ce nœud* : « Ce serveur » est l'adresse que l'**autre** nœud utilise pour joindre celui-ci.
- Le second nœud reste sur « Synchronisation… » : il attend le primaire. Vérifiez que le cluster est **activé** sur
  le premier nœud et que le témoin répond.

**Un nœud reste « isolé »**
Il ne voit ni le primaire ni le droit de devenir primaire (témoin injoignable, ou données en retard). Vérifiez le
témoin (`docker logs leazone-witness`) et la page Cluster (raison affichée). Sans témoin, utilisez *Promouvoir ce nœud*.

**« Ce nœud est secondaire : configuration en lecture seule »**
C'est normal : modifiez sur le primaire (lien dans le bandeau), ou passez par l'IP virtuelle.

**Je me suis bloqué avec la liste d'IP autorisées**
`docker exec -it leazone /leazone admin reset-ui-allowlist`.

**Vérifier les capabilities effectives**
`docker exec leazone /leazone caps` affiche par exemple `NET_BIND_SERVICE=yes NET_RAW=yes NET_ADMIN=no`.

`leazone internal setcap` et `leazone internal install` servent **uniquement** à construire l'image. Ne les lancez
pas sur un binaire de l'hôte : tout utilisateur qui pourrait l'exécuter recevrait ces capabilities avec sa propre
configuration. Hors image, `setcap` retire donc le droit d'exécution aux « autres » (droits 0750 au plus). Quoi qu'il
arrive, Leazone ne retire jamais de l'interface une adresse principale de l'hôte qu'il n'a pas ajoutée : une
IP virtuelle égale à l'adresse de l'hôte est refusée (erreur sur la page Cluster).

---

## Développement

```bash
cd web && npm ci && npm run build && cd ..
```

Traduction anglaise : les textes sont écrits en français dans le code et passent par `t("…")`
(`web/src/lib/i18n.ts`) ; leur version anglaise est dans `web/src/locales/en/` (un texte absent reste en
français). Un test vérifie que chaque traduction garde les mêmes `{variables}`.

Les messages du serveur (erreurs, états) sont toujours en français, dans l'API aussi. L'interface en anglais les traduit
à l'affichage avec `serverText()` (`web/src/lib/server-text.ts`) et `web/src/locales/en/server.ts`. Un test lit le code Go
et signale chaque message qui n'a pas encore son texte anglais.

Tests de l'interface (fonctions utiles, sans navigateur) :

```bash
cd web && npm test && cd ..
```

```bash
go test ./...
```

```bash
test/integration/phase1.sh
```

```bash
sudo go test -tags integration -v ./test/integration/
```

Le binaire seul fonctionne aussi hors Docker (`go build ./cmd/leazone`), avec `LEAZONE_DATA_DIR`,
`LEAZONE_LOG_DIR` et `LEAZONE_CONFIG_DIR` pointant vers des dossiers accessibles.
