# Gestion des membres, départs et transfert de propriété (issue #10)

Package `memberships` : ajout d'un compte existant, changement de rôle, retrait,
départ et transfert de propriété d'un groupe, chacun dans une transaction
PostgreSQL (`database/sql`, driver pgx v5), plus les handlers HTTP testables.
En mode géré, `cmd/gateway` monte `NewPostgresHandler` derrière le middleware de session.
Le contrat figure dans `api/openapi.json`.

## Ce qui est réutilisé

- `access.Decide` (#9) décide chaque action sur des faits lus en base. Aucune
  règle de rôle n'est recopiée ici.
- Les rôles et le schéma sont ceux de #4/#9 (migration 0001, non modifiée).
- L'acteur est le compte de la session serveur (`Authenticator`, relié à #6 et
  au compte provisionné par #7). Rien dans les en-têtes, la requête ou le corps
  ne désigne un acteur ou un tenant : un corps contenant un champ inconnu
  (`actor`, `tenant_id`, `issuer`...) est refusé en 400.

## Garanties transactionnelles

Chaque opération, en `READ COMMITTED` :

1. verrouille la ligne du tenant (`FOR NO KEY UPDATE`) : les opérations d'un
   même groupe s'exécutent l'une après l'autre, les autres groupes ne sont pas
   bloqués ;
2. interroge l'`ArchiveGuard` (voir plus bas) ;
3. lit et verrouille l'adhésion de l'acteur et celle de la cible ;
4. appelle `access.Decide` ;
5. écrit en recomptant les propriétaires, puis valide. Les triggers différés de
   la migration 0001 revérifient au commit (`ErrConflict`) : filet de sécurité.

| Opération | Effet |
|---|---|
| `Add` | ajoute un compte existant en `admin`, `member` ou `reader`. Jamais `owner`, jamais soi-même, jamais dans un tenant personnel. |
| `ChangeRole` | change le rôle d'un membre non propriétaire. Jamais son propre rôle. |
| `Remove` | retire un autre membre non propriétaire. |
| `Leave` | supprime l'adhésion de ce groupe uniquement : le tenant personnel, le compte et les autres groupes sont intacts. Un propriétaire reçoit `ErrOwnerMustTransfer`. |
| `TransferOwnership` | promeut un `admin` ou `member` en `owner` et rétrograde l'acteur en `admin`, dans la même transaction. |

Le dernier propriétaire ne peut pas être supprimé ni rétrogradé :
`deleteMember` et `setRole` recomptent les propriétaires sous le verrou du tenant
(`ErrLastOwner`), même si la matrice de #9 est assouplie un jour. Une
promotion précède la rétrogradation dans un transfert, donc le groupe a toujours
au moins un propriétaire.

## Archivage (#8) : colonne réelle, fail-closed

Le cycle de vie d'un groupe (#8) archive en écrivant `tenants.archived_at`
(migration `0002_groups`). `PostgresArchiveGuard()` lit
`archived_at IS NOT NULL` **dans la transaction du service, après le verrou de la
ligne du tenant** : l'archivage de `groups/pgstore` prend le même verrou
(`FOR UPDATE`), donc un archivage concurrent est soit déjà visible, soit attend
la fin de l'opération d'adhésion. Il ne peut pas s'intercaler entre la lecture
de l'état et l'écriture (testé, voir plus bas).

`NewService` exige toujours un `ArchiveGuard` non nul. Toute erreur (tenant
introuvable, colonne absente parce que 0002 n'est pas appliquée, panne) donne
`ErrUnavailable` (503) sans écriture. Un groupe archivé n'accepte que le départ
(règle de `Decide`). `FailClosedArchive` et `ArchiveGuardFunc` restent pour les
appelants qui ne doivent pas répondre.

## Politique de comptes

`NewService` et `Config.Policy` prennent la politique du provisionneur
(`provision.Policy`, `GATEWAY_ACCOUNT_POLICY`). Elle est obligatoire, sans
valeur par défaut : une valeur vide ou inconnue empêche la construction.

| Politique | Comportement |
|---|---|
| `personal` | **fermé** : toute opération est refusée (`DeniedError`, raison `ReasonGroupsDisabled`, 403 `forbidden` identique aux autres refus) avant tout accès à la base. L'authentification passe d'abord (401/503 inchangés). |
| `groups` | ouvert. Pas de tenant personnel provisionné ; un tenant personnel hérité d'un ancien mode `both` reste inaccessible (`Decide`). |
| `both` | ouvert. Le départ d'un groupe préserve le tenant personnel. |

## Identité de session

`NewSessionAuthenticator(db, sessions)` adapte `httpapi.Authenticator` (la
session serveur de #6, après son `Middleware`) à l'`Authenticator` du package :
la paire OIDC `(issuer, subject)` de la session est résolue en compte par
`external_references` (comparaison exacte, jamais l'email). Pas de session :
`ErrUnauthenticated` (401). Identité sans compte : 401. Session indisponible,
identité vide ou panne de base : 503. Aucun texte d'erreur ne contient l'issuer
ou le subject. Aucune en-tête, requête ou corps ne désigne l'acteur.

## Constructeur pour le montage

```go
memberships.NewPostgresHandler(memberships.Config{
    DB:       db,                 // pool avec migrations 0001 et 0002
    Sessions: sessionManager,     // httpapi.Authenticator (session.Manager)
    Policy:   cfg.Auth.Policy,    // provision.Policy
    Logger:   logger,             // optionnel
}) (http.Handler, error)

memberships.Patterns() []string   // motifs ServeMux à enregistrer
```

Le constructeur ne monte rien et ne modifie pas le routeur global : l'appelant
enregistre le handler sur chaque motif de `Patterns()` et l'enveloppe du
`Middleware` de session (Origin, CSRF, rotation), faute de quoi
`Authenticate` répond 503.

## Routes en mode géré

| Route | Succès |
|---|---|
| `GET /v1/tenants/{tenant_id}/members` | 200, liste des membres (owner ou admin, voir plus bas) |
| `POST /v1/tenants/{tenant_id}/members` `{"user_id","role"}` | 201 |
| `PATCH /v1/tenants/{tenant_id}/members/{user_id}` `{"role"}` | 200 |
| `DELETE /v1/tenants/{tenant_id}/members/{user_id}` | 204 |
| `POST /v1/tenants/{tenant_id}/leave` | 204 |
| `POST /v1/tenants/{tenant_id}/ownership-transfer` `{"user_id"}` | 200 |

Ordre : authentification (401, 503), syntaxe du chemin (400), corps (400, 413,
415), puis le service : 403 pour tout refus de `Decide` (même corps pour un
tenant absent et un tenant dont l'appelant n'est pas membre, la raison reste
dans les journaux), 404 compte à ajouter inconnu (pour un gestionnaire
seulement), 409 `owner_must_transfer`, `synced_membership` ou `conflict`, 503 pour toute autre
défaillance (base, archivage inconnu). Erreurs en `application/problem+json`.

## Adhésions synchronisées (#11), `Config.GroupSync`

`Config.GroupSync` (ou `WithGroupSync()` sur le service) vaut `false` par défaut :
comportement de #10, seules les adhésions manuelles existent, la migration 0011
n'est pas requise. À `true`, le constructeur exige la migration `0011_group_sync`
(`CheckGroupSync` : vue `effective_memberships` et table `synced_memberships`
lisibles par le rôle de la gateway), sinon il échoue.

Avec `GroupSync` :

- **Rôles effectifs** : `access.Decide` reçoit le rôle effectif de l'acteur et
  de la cible (le plus fort entre la ligne manuelle et la ligne synchronisée
  **active**, lu dans la vue `effective_memberships`, qui reste à 3 colonnes).
  Un admin synchronisé agit en admin ; un admin ne peut ni rétrograder ni retirer
  un pair admin, quelle que soit sa ligne manuelle. `owner` n'est jamais
  synchronisé. « Active » suit la vue : `expires_at > statement_timestamp()` (borne stricte,
  horloge de la base). Une ligne expirée ne protège rien et n'est pas listée.
  Si la vue contredit les lignes dont elle dérive, l'opération échoue fermée
  (`ErrUnavailable`).
- **Les opérations manuelles n'écrivent que la ligne manuelle.** Aucune ne crée,
  modifie ou supprime une ligne synchronisée.
- **Protection** (`ErrSyncedMembership`, 409 `synced_membership`, rien n'est
  écrit, renvoyé seulement à un acteur déjà autorisé par `Decide`) :

| Cible (ou acteur pour `Leave`) | Résultat |
|---|---|
| synchronisée active seule | `ChangeRole`, `Remove`, `TransferOwnership`, `Leave` refusés ; `Add` refusé par `Decide` (`role_change_denied`, 403) car le compte a déjà un rôle effectif |
| manuelle et synchronisée active | `ChangeRole` ne modifie que la ligne manuelle et refusé s'il élève le rôle effectif ; `Remove` et `Leave` retirent la seule ligne manuelle (le compte reste membre par la synchronisation) ; `TransferOwnership` refusé |
| manuelle seule, ou synchronisée expirée | comme sans `GroupSync` |

  Les droits manuels distincts sont donc préservés, et un membre synchronisé ne
  peut être ni modifié, ni retiré, ni promu propriétaire, ni élevé à la main.
- **Sérialisation** : les lignes synchronisées sont lues sous le verrou de ligne
  du tenant déjà pris par chaque opération ; elles ne sont pas verrouillées une
  seconde fois. La réconciliation des grants doit prendre le même verrou de
  tenant (migration/store, hors de ce paquet).
- **Audit (#27) inchangé** : une mutation autorisée trace le rôle de la ligne
  manuelle déplacée, un refus de `Decide` le rôle effectif vu par la décision. Le
  refus de protection (`ErrSyncedMembership`) n'est pas un refus d'accès : comme
  `ErrLastOwner` ou un conflit, il n'est pas tracé.

La lecture du rôle synchronisé et celle du rôle effectif partagent le même horodatage PostgreSQL. Une expiration entre deux allers-retours ne provoque donc pas de désaccord artificiel.

## Liste des membres

`Service.List(ctx, actor, tenant)` et `GET /v1/tenants/{tenant_id}/members`.
Réservé aux owner et admin effectifs (`access.Decide`, `membership.list`, groupe
seulement). Réponse :

```json
{"tenant_id": "…", "members": [
  {"user_id": "…", "role": "admin", "manual_role": "reader", "synced_role": "admin",
   "sources": ["manual", "synced"], "current": false}
]}
```

- `user_id` est l'identifiant opaque du compte de la gateway (`users.id`), celui
  des autres routes. Rien d'autre n'identifie le compte : ni sujet OIDC, issuer,
  e-mail, nom ou expiration. Aucun secret n'est lu.
- `role` est le rôle effectif ; `manual_role` et `synced_role` valent `null`
  quand la source n'existe pas (une synchronisation expirée n'en est pas une) ;
  `sources` liste `manual` puis `synced` ; `current` désigne le compte de la
  session. Sans `GroupSync` : adhésions manuelles seules, `synced_role` nul.
- Ordre stable : rôle effectif décroissant, puis identifiant. Pas de pagination.
- **Pas de fuite** : tenant inexistant, tenant dont on n'est pas membre, tenant
  personnel (même pour son propriétaire), groupe archivé, membre ou lecteur
  effectif, politique `personal` : même 403 `forbidden`, même corps. Seul le
  journal (#27) distingue les raisons, pour les tenants existants.
- Lecture cohérente (transaction `REPEATABLE READ` en lecture seule) sans verrou
  de ligne : elle n'attend ni ne retarde un changement d'adhésion. Un refus d'un
  tenant existant est tracé comme ceux des mutations (`membership.list`, sans
  rôle) ; une lecture réussie n'est pas tracée.

## Journal d'audit (#27), activation explicite

En mode `groups` ou `both`, la gateway exige les migrations `0027_audit` et
`0046_audit_denial_aggregation` et active
le journal pour chaque mutation. La politique `personal` interdit ces mutations
et ne requiert pas cette migration. Un appelant qui construit directement le
service doit fournir `WithJournal` ou `Config.Journal` pour activer le journal.

```go
// À l'intégration, au montage :
memberships.NewPostgresHandler(memberships.Config{
    DB: db, Sessions: sessionManager, Policy: cfg.Auth.Policy,
    Journal: memberships.NewAuditJournal(memberships.AuditJournalOptions{Logger: logger}),
})
// ou, avec le service seul :
memberships.NewService(db, guard, policy, memberships.WithJournal(journal))
```

| Événement | Écriture | Si elle échoue |
|---|---|---|
| `Add`, `ChangeRole`, `Remove`, `Leave`, `TransferOwnership` autorisés | dans **la transaction de la mutation**, après l'écriture et avant le commit (`audit/pgstore.NewAppender(tx)`) | rien n'est changé : `ErrUnavailable` (503) |
| refus de `access.Decide` par un tenant existant | **après le rollback**, sur le pool, par une écriture à part, même si la requête a été annulée entre-temps. Un seul événement par (groupe, compte, action, raison) et par fenêtre (une heure par défaut, `AuditJournalOptions.DenialWindow`) : les répétitions incrémentent un compteur (migration 0046, #46) | le refus reste le même 403 ; l'échec est compté comme écriture échouée et signalé par le journal |

- Une entrée contient : horloge serveur, identifiant d'événement aléatoire,
  corrélation, compte de la session, tenant du chemin, action, issue, code de
  raison fermé, compte cible, rôle avant et après. Rien d'autre n'a de colonne :
  ni en-tête, ni cookie, ni jeton, ni sujet OIDC, ni adresse e-mail, ni message
  d'erreur du pilote (le journal technique ne reçoit que le SQLSTATE).
- Les rôles : `Add` (aucun puis rôle accordé), `ChangeRole` (avant, après),
  `Remove` (rôle retiré, aucun), `TransferOwnership` (rôle de l'héritier avant,
  `owner` ; la rétrogradation de l'acteur en `admin` en découle), `Leave` sans
  rôle (le vocabulaire de #27 n'en porte pas pour ce départ). Un rôle hors des
  quatre rôles stockés n'est jamais copié.
- Corrélation : `NewHandler` fixe `X-Request-Id`, généré par le serveur, comme
  corrélation de la requête (`WithCorrelation`). Aucun en-tête du client n'est
  lu. Un appel direct au service sans identifiant, ou avec un identifiant qui
  n'a pas la forme serveur (hexadécimal et tirets, 16 à 64 caractères), reçoit un
  identifiant frais.
- Un refus est rattaché au tenant visé, jamais à celui du demandeur. Ne sont
  pas tracés : un tenant inexistant (pas de journal où écrire), la politique
  `personal` (fermée avant toute lecture), un compte à ajouter introuvable, un
  conflit ou une panne : ce ne sont pas des refus d'accès.
- Le conflit HTTP 409 `synced_membership` survient après autorisation de
  l’opération par `Decide`. Comme les autres conflits sans modification,
  il ne produit aucune entrée. Les refus 403 de la liste sont tracés.
- `Config.Journal` non nul : le constructeur appelle `Journal.Ready` et échoue si
  `audit_events` ou `audit_denial_windows` est absente, ou si le rôle de la
  gateway ne possède pas tous les droits requis, soit `SELECT` et `INSERT`
  sur la première et `SELECT`, `INSERT` et `UPDATE` sur
  la seconde (voir `audit/README.md`). Le montage ne démarre donc pas sans
  pouvoir tracer. `AuditJournalOptions.Metrics` reçoit les refus écrits, les refus
  comptés et les écritures échouées, séparément.
- Seuls `journal_audit.go` et `journal_audit_test.go` importent `internal/audit`.
  Sans #27 dans l'arbre, ces deux fichiers sont à écarter : le reste du paquet
  (`journal.go`, le port `Journal`, `WithJournal`) compile et passe ses tests.

Tests : `journal_test.go` (port, avec un journal factice : atomicité, ordre
transaction et rollback, corrélation, aucune trace pour les cas hors périmètre) et
`journal_audit_test.go` (PostgreSQL réel avec 0001, 0002, 0027 et 0046 : événements
lisibles par `audit.Reader`, rôle `INSERT` + `SELECT` seulement, aucun secret,
cohérence sous concurrence). Une panne simulée du journal (déclencheur qui
lève) doit annuler chaque mutation.

## kagent

Aucun appel à kagent : ces actions sont purement SQL et `Decide` reçoit le
niveau kagent « indisponible » (valeur zéro). Une panne de kagent ne peut donc
ni ouvrir ni bloquer un changement d'adhésion, et aucun accès hors du tenant
autorisé n'en dépend.

## Tests

Prérequis : Docker. Les tests démarrent un PostgreSQL jetable
(`postgres:18-alpine`, port lié à 127.0.0.1, mot de passe aléatoire, sans
volume), appliquent les **vraies** migrations
`../../migrations/sql/0001_identity_tenancy.up.sql` et `0002_groups.up.sql` sur
une base neuve par test, puis suppriment le conteneur.

```bash
cd gateway
go vet ./internal/memberships/
MEMBERSHIPS_PG_REQUIRED=1 go test -race -count=1 ./internal/memberships/
```

- `POSTGRES_IMAGE` change l'image ; `MEMBERSHIPS_PG_ADMIN_DSN` utilise un
  serveur **jetable** déjà démarré (des bases y sont créées, jamais supprimées) ;
  `MEMBERSHIPS_PG_REQUIRED=1` échoue au lieu d'ignorer les tests sans serveur.
- `concurrency_test.go` : deux retraits concurrents des deux derniers
  propriétaires, retraits concurrents d'un même membre, transfert contre départ
  de l'héritier, deux transferts du même propriétaire, transfert contre retrait
  de sa cible, ajouts concurrents, archivage (colonne réelle) pendant un ajout.
  Chaque test boucle sur 25 tours.
- `archive_test.go` : garde sur `tenants.archived_at`, absence de la colonne
  (0001 seule) refusée en 503, et archivage par le vrai store de #8
  (`groups/pgstore`) contre ajout, transfert et départ ; l'archivage attend une
  opération d'adhésion en cours (déterministe).
- `policy_test.go` : `personal` fermé sans accès base, `groups` et `both`,
  tenant personnel préservé, tenant personnel hérité inaccessible.
- `sync_test.go` (migration 0011 en plus) : rôles effectifs de l'acteur et de la
  cible, protection des adhésions synchronisées actives, droits manuels
  distincts, lignes expirées, audit ; `list_test.go` : liste (rôles, provenance,
  compte courant, refus indiscernables, HTTP, sans verrou), constructeur avec
  `GroupSync`.
- `session_test.go` : résolution `(issuer, subject)` exacte, échecs fermés.
- `postgres_test.go` : constructeur, parcours complet par l'identité de session
  sur un vrai groupe, politique `personal`, groupe archivé, `Patterns()`.
- `service_test.go`, `handler_test.go` : rôles, auto-promotion, isolation entre
  tenants, codes HTTP, corps stricts, refus indiscernables.

Sans le verrou du tenant, sans lecture réelle de `archived_at` ou avec la
politique `personal` ouverte, ces tests échouent (vérifié par mutation).

## Dépendances

Aucune nouvelle dépendance : `go.mod` de la gateway porte déjà pgx v5.13.0 et ses
indirectes. Seuls les tests importent le driver, `groups/pgstore` et
`groups` ; le code de production importe `access`, `tenant`, `httpapi` et
`provision` (types `Policy` seulement), et, pour le seul `journal_audit.go`,
`audit` et `audit/pgstore` (#27).

## Limites

- La liste n'est pas paginée (tous les membres d'un groupe sont renvoyés).
- Le départ supprime l'adhésion. La coupure des flux et sessions kagent déjà
  ouverts (#18) et la purge des conversations restent à faire.
- Ce paquet ne synchronise rien : la réconciliation des groupes Keycloak (#11)
  écrit `synced_memberships` ailleurs. Un second propriétaire ne peut apparaître
  que par un autre chemin (aucun ici), d'où la garde défensive.
- Journal : les refus répétés d'un compte sont bornés par fenêtre (un événement
  et un décompte, voir `audit/README.md`) ; il n'y a toujours pas de limitation de
  débit globale (un compte peut varier action et raison, dans un ensemble fini) ;
  un refus dont le tenant n'existe pas n'est pas tracé ; la rétrogradation de
  l'ancien propriétaire lors d'un transfert n'a pas d'événement propre.
- Un propriétaire d'un groupe archivé ne peut ni transférer (groupe archivé) ni
  partir (propriétaire) : règle de `Decide`, inchangée ici.
- Aucun test ne tourne contre un vrai serveur kagent : aucune de ces actions n'en
  dépend.
