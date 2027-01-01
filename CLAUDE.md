# Leazone : guide pour Claude

Serveur DNS + DHCP avec interface web et haute disponibilité (2 nœuds + un témoin). Un seul binaire Go sans CGO, base
SQLite, interface React embarquée. Le dépôt est **public**.

## Langue et style

- Textes de l'interface, messages d'erreur, README, CHANGELOG et messages de commit : **en français simple**.
- Commentaires du code, noms et journaux du serveur (`slog`) : en anglais. Quelques avertissements destinés à
  l'administrateur sont en français.
- Interface : chaque texte passe par `t("…")`, avec sa traduction dans `web/src/locales/en/`.
- Un commentaire dit *pourquoi*, pas *quoi*. Les limites et les choix de sécurité sont expliqués à côté de leur constante.

## Commandes

```bash
cd web && npm ci && npm run build && npm test   # types, build et tests de l'interface
cd web && npm run gen:api                        # après chaque changement de api/openapi.yaml
gofmt -l ./cmd ./internal ./api ./web ./test     # ne doit rien afficher
go vet ./... && go vet -tags integration ./test/integration/
go test -race -count=1 -timeout 25m ./...        # long : internal/api et internal/cluster prennent plusieurs minutes
```

- Pendant le travail, tester seulement les paquets touchés (`go test -race ./internal/dnssrv`), puis tout avant de pousser.
- `internal/cluster` a des tests sensibles au temps : sur une machine chargée, relancer seul un test en échec **avant** de
  conclure, puis tout le paquet.
- `npm run build` modifie `web/tsconfig.tsbuildinfo` : ne pas le commiter (`git checkout web/tsconfig.tsbuildinfo`).
- Lancer le binaire hors Docker : `go build ./cmd/leazone`, avec `LEAZONE_DATA_DIR`, `LEAZONE_CONFIG_DIR`,
  `LEAZONE_HTTP_LISTEN` et `LEAZONE_DNS_PORT` / `LEAZONE_DHCP_PORT` / `LEAZONE_DHCP6_PORT` / `LEAZONE_DOT_PORT` sur des ports libres.

## CI et publication

- `ci.yml` tourne à chaque push de branche (sauf si seuls des `.md` ou `docs/` changent) : `checks.yml` (interface, Go,
  vulnérabilités), image amd64 + arm64, puis tests Docker (`test/integration`).
- Seule la CI fait ces tests : scénarios Docker (cluster, VLAN), DHCP sur un vrai lien (root, espaces de noms réseau),
  résolution depuis les vrais serveurs racine (`LEAZONE_LIVE_DNS=1`, non bloquant).
- `TestUpgrade` (`test/integration/upgrade_test.go`) met à jour un cluster en 1.13.1, nœud par nœud, puis change sa clé. Garder ce
  point de départ (dernière version en Ed25519) et le numéro 1.14 de l'image testée : plus d'une version mineure d'écart est refusé.
- Un nouveau push annule la CI en cours sur la même branche.
- **Publier** : *Actions > Release > Run workflow* sur `main`, avec la version sans `v`. Le workflow crée le tag lui-même.
  Pousser un tag ne publie rien. Ne publier que si le propriétaire le demande.
- Avant une version : une section en tête de `CHANGELOG.md` (« À faire après la mise à jour », « Ce qui change pour vous »,
  « Sécurité », « Corrections »).
- Actions et images de base sont fixées par SHA ou digest : garder cette règle.

## Où est quoi

| Dossier | Rôle |
|---|---|
| `cmd/leazone` | commandes : `serve`, `witness`, `backup`, `restore`, `admin`, `migrate`… |
| `internal/app` | démarrage et câblage de tous les composants |
| `internal/api` | HTTPS, API REST, routes (`routes.go`), rôles, CSRF |
| `internal/auth` | comptes, sessions, passkeys, TOTP, SSO (OIDC), jetons d'API |
| `internal/dnssrv` | serveur DNS : zones, cache, redirecteurs, résolution récursive, validation DNSSEC |
| `internal/dnsconf`, `dnsmgr` | configuration DNS validée, rechargement du serveur |
| `internal/dnsupdate`, `dnsxfr`, `dnssec` | mises à jour signées (TSIG), copies de zones, clés de signature |
| `internal/dhcpsrv`, `dhcp6` | serveurs DHCPv4 et DHCPv6 |
| `internal/dhcpconf`, `dhcpmgr`, `ddns` | configuration DHCP, rechargement, noms DNS des baux |
| `internal/ethsrc`, `netif`, `vip`, `caps` | trames et MAC, interfaces, IP virtuelle, droits Linux |
| `internal/cluster` | haute disponibilité ; `repl` (réplication), `pki` (clés et certificats), `proto` |
| `internal/witness` | témoin qui départage les deux nœuds |
| `internal/backup`, `offsite` | sauvegarde chiffrée, restauration, copies hors du serveur |
| `internal/blocking` | listes et règles de blocage |
| `internal/querylog`, `stats`, `audit`, `history` | journaux, statistiques, audit chaîné, annulation |
| `internal/notify` | alertes : webhook, ntfy, e-mail, syslog |
| `internal/store` | SQLite et migrations |
| `web/src` | React + TypeScript + Tailwind ; `pages/`, `lib/` (fonctions testées), `locales/en/` |
| `compose/` | fichiers Docker Compose fournis aux utilisateurs |

`docs/PLAN.md` est le plan de départ : utile pour l'idée générale, pas à jour dans le détail. Le README fait foi pour le
comportement.

## Règles à suivre pour certains changements

**Route d'API** : la déclarer dans `internal/api/routes.go` avec le bon niveau d'accès **et** dans `api/openapi.yaml`
(`TestOpenAPICoverage` compare les deux), puis `npm run gen:api`. Écrire l'action dans l'audit (`s.record`), sans secret.

**Migration** (`internal/store/migrations/NNNN_nom.up.sql` et `.down.sql`) : numéros qui se suivent sans trou, jamais de
changement dans une migration déjà publiée. Les données d'une version publiée doivent rester lisibles.

**Nouvelle table** : décider si elle est répliquée (`internal/cluster/repl/repl.go`).
- `ConfigTables` : écrite seulement par le primaire, et aussi mise dans les sauvegardes. Ajouter son nom lisible dans
  `web/src/pages/settings/backup-tab.tsx`.
- `StateTables` : écrite par chaque nœud puis fusionnée. Donner sa règle dans `mergeRules` ou `unionTables`.
- `historyTables` (`history.go`) : liste de ce qui peut être annulé. Jamais de compte, de secret ni de droit d'accès.
- Un nœud de la version précédente doit pouvoir ignorer la nouveauté : les deux nœuds ne sont pas mis à jour en même temps.

**Écriture de configuration** : elle ne doit réussir que sur le primaire. Suivre le chemin des fonctions voisines.

**Réglage** : validation côté serveur, erreur par champ, ligne dans le README s'il est visible par l'utilisateur.

## Principes de sécurité à garder

- Le réseau local n'est pas de confiance : l'adresse source, la MAC, le DUID et le nom d'un client sont écrits par lui. Les
  vérifier avec ce que l'hôte sait (interface, table de routage, trame reçue, bail).
- Tout ce qu'un client peut faire grossir a une limite : mémoire, places, taille, durée, par client **et** au total. Un
  client bruyant ne doit pas priver les autres.
- Les vrais clients DNS et DHCP passent avant l'interface, les journaux et les statistiques.
- Un accès retiré ne revient pas : ni par une restauration, ni par une annulation, ni par la reprise d'un changement perdu,
  ni par un nœud resté coupé. Ne pas compter sur des horloges à l'heure pour cela.
- Une signature, un code ou un jeton à usage unique est enregistré **avant** d'agir, et partagé avec l'autre nœud.
- Les secrets sont chiffrés en base et jamais réaffichés, y compris l'adresse d'un webhook. Pas de secret dans les
  journaux, l'audit ou une erreur renvoyée.
- Les requêtes vers une adresse donnée par un tiers (redirection, liste, délégation) ne vont pas vers le réseau interne.
- En cas de doute, refuser, avec un message qui dit à l'administrateur quoi faire.
- Limite connue d'une protection : la dire dans le README avec le bon réglage. Ne pas décrire d'attaque dans un commit, une
  PR ou le CHANGELOG.

## Tests

- Chaque correction a un test qui échoue sans elle.
- Ne pas désactiver ni affaiblir un test pour le faire passer. Si un comportement change exprès, le dire dans le commit.
- Pas d'accès à Internet dans les tests normaux : serveurs simulés sur `127.0.0.1`.
- Arrêter ce qu'un test démarre avant de le remplacer (détecteur de courses `-race`).
- Un écran modifié : l'ouvrir dans un navigateur, en français et en anglais.
