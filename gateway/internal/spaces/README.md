# Liste des espaces pour le sélecteur Canvas (issue #19)

En mode géré, `GET /v1/tenants` liste les espaces accessibles au compte connecté.
Le champ facultatif `can_create_group` vaut `true` uniquement si la politique
autorise les groupes et si le compte figure dans `GATEWAY_GROUP_CREATORS`.
Une valeur absente implique un refus. Le montage HTTP de la création de groupes
fait partie du lot #8. Le service de création vérifie la même liste à chaque appel.

## Contrat JSON

`200 application/json`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` :

```json
{
  "can_create_group": true,
  "tenants": [
    { "id": "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f", "kind": "personal", "name": null, "role": "owner" },
    { "id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d", "kind": "group", "name": "Plateforme", "role": "member" }
  ]
}
```

| Champ | Valeur |
|---|---|
| `can_create_group` | Champ facultatif à la racine, présent avec la valeur `true` si la création est autorisée. |
| `id` | UUID canonique minuscule du tenant. |
| `kind` | `personal` ou `group`. |
| `name` | Nom du groupe (`tenants.name`, migration 0002). `null` pour un espace personnel : le client affiche son propre libellé traduit. |
| `role` | `owner`, `admin`, `member` ou `reader` : rôle du compte dans ce tenant. |

- Un compte sans adhésion, ou inconnu de la base, reçoit un tableau `tenants` vide (200).
- Tri déterministe : l'espace personnel d'abord, puis les groupes par nom (sans
  tenir compte de la casse, puis nom exact), puis par `id`.
- L’autorisation de créer un groupe est indépendante des adhésions existantes.

Erreurs, en `application/problem+json` (`{code,title,status,request_id}`, type
`httpapi.Problem`), sans identité, nom, requête SQL ni texte de cause :

| Statut | `code` | Quand |
|---|---|---|
| 401 | `unauthenticated` | L'`Authenticator` répond `httpapi.ErrUnauthenticated`, ou produit une identité inutilisable (issuer ou subject vide, NUL, UTF-8 invalide). `WWW-Authenticate: Session realm="canvas"`. |
| 404 | `not_found` | Tout chemin autre que `/v1/tenants`. |
| 405 | `method_not_allowed` | Autre méthode que GET et HEAD (`Allow: GET, HEAD`). |
| 503 | `unavailable` | Panne de l'`Authenticator` (autre que non authentifié), de PostgreSQL, requête annulée, schéma incompatible avec la politique, ou valeur stockée illisible (id invalide, groupe sans nom). |

Ordre d'évaluation : chemin, méthode, authentification, base. Rien n'est lu de la
requête du navigateur (en-tête, paramètre, corps, cookie) : l'identité vient du
seul `httpapi.Authenticator` fourni à `New`.

## Ce qui est listé

Une seule requête SQL par appel (`READ COMMITTED`, aucune transaction ouverte)
relie le compte de l'identité `(issuer, subject)` (`external_references`), ses
adhésions (`memberships`) et les tenants. `New` choisit la requête selon la
politique `provision.Policy` :

| Politique | Requête | Colonnes lues sur `tenants` | Migrations requises |
|---|---|---|---|
| `personal` | espaces personnels seulement, sans lire `name` ni `archived_at` | `id`, `kind`, `personal_owner_user_id` | 0001 |
| `groups` | groupes seulement, `archived_at IS NULL` | + `name`, `archived_at` | 0001 et 0002 |
| `both` | personnels et groupes, `archived_at IS NULL` | + `name`, `archived_at` | 0001 et 0002 |

Puis, pour toutes les politiques :

1. le nom d'un espace personnel n'est jamais lu, ni celui d'un type masqué ;
2. avec `groups` et `both`, un groupe archivé est exclu par la requête : son nom
   ne quitte donc jamais la base ;
3. `access.Decide` avec l'action `tenant.view`, sur la ligne telle que stockée (rôle
   connu, adhésion du bon compte dans le bon tenant, tenant personnel réservé à son
   titulaire). Un refus retire l'entrée sans erreur.

Un membre retiré n'a plus de ligne d'adhésion : ni l'id ni le nom du groupe
n'apparaissent. Rien n'est mis en cache : un ajout, un changement de rôle, un
retrait ou un archivage se voit à la requête suivante. Pas de tenant global.

Le nom d'un espace personnel n'est jamais servi, même si `tenants.name` en contient
un : le libellé est une affaire de traduction côté client.

## Utilisation

```go
h, err := spaces.New(spaces.Config{
    Authenticator: auth,   // httpapi.Authenticator du serveur
    DB:            db,     // *sql.DB, driver pgx (github.com/jackc/pgx/v5/stdlib)
    GroupCreators: creators, // nil masque la création
    Policy:        policy, // provision.ParsePolicy(...)
})
mux.Handle(spaces.Pattern, h)
```

`New` refuse (sans handler) un authentificateur ou une base `nil` et une politique
inconnue ou vide. Le rôle PostgreSQL de la passerelle n'a besoin que de `SELECT`
sur `external_references`, `tenants` et `memberships`.

## Schéma requis (migrations 0001 et 0002)

Le paquet lit le schéma réel de `gateway/migrations/sql` et n'ajoute rien :

- 0001 : `users`, `external_references`, `tenants` (`id`, `kind`,
  `personal_owner_user_id`) et `memberships` (`role` parmi `owner`, `admin`,
  `member`, `reader`).
- 0002 : `tenants.name`, `tenants.archived_at` (et `updated_at`). Elle impose un
  nom non vide pour un groupe, aucun nom pour un espace personnel
  (`tenants_name_kind_check`) et interdit d'archiver un espace personnel
  (`tenants_personal_not_archived_check`).

La passerelle vérifie ces colonnes au démarrage (`requireSchema`) : `name` et
`archived_at` seulement pour `groups` et `both`. En mode `personal`, 0002 peut donc
être absente, et la requête personnelle ne dépend ni de `name` ni de
`archived_at`. Elle n'a pas besoin du filtre d'archivage : 0002 garantit qu'un
espace personnel n'est jamais archivé, et sans 0002 l'archivage n'existe pas. Le
libellé d'un espace personnel est de toute façon laissé au client (`name: null`).

Avec `groups` ou `both` sur une base sans 0002, la requête échoue (503), sans repli
vers une liste sans noms. Un groupe sans nom (donnée corrompue, impossible avec
0002) est aussi un 503 : une liste n'est jamais partielle.

## Tests

`go test -race ./internal/spaces/`, lancé depuis `gateway/` d'un arbre qui contient
aussi `migrations/sql` (0001 et 0002), `access`, `httpapi`, `provision` et `tenant`,
démarre un PostgreSQL éphémère dans Docker (image `postgres:18-alpine`,
surchargeable avec `POSTGRES_IMAGE`) sur 127.0.0.1, port et mots de passe
aléatoires, sans volume. Chaque test reçoit une base fraîche, construite en
appliquant les fichiers `0001_identity_tenancy.up.sql` puis `0002_groups.up.sql`
tels quels, et un rôle `gw_app` non propriétaire qui n'a que `SELECT` sur
`external_references`, `tenants` et `memberships`. Sans Docker les tests SQL sont
ignorés ; avec `SPACES_PG_REQUIRED=1` ils échouent. Les tests sans base (refus
avant toute requête) tournent toujours.

Couverts : isolation entre trois comptes et les trois politiques (rôles `owner`,
`admin`, `member` et `reader`, groupes archivés propres ou partagés, groupes d'un
autre compte), archivage puis rétablissement vus à la requête suivante pour chaque
politique, contrat JSON exact pour chaque politique, tableau vide, adhésion ajoutée,
rôle changé ou retirée, nom d'un groupe retiré ou archivé absent du corps, libellé
personnel `null`, `access.Decide` sur un tenant personnel corrompu, couple
issuer/subject, identité usurpée par en-têtes et paramètres, tri, HEAD, 401, 404,
405, pannes (pool fermé, droit retiré, serveur injoignable, requête annulée, groupe
sans nom).

Mode `personal` : une base arrêtée à 0001 est servie normalement ; avec 0002
appliquée mais `name` et `archived_at` illisibles pour le rôle, la liste personnelle
répond encore, alors que `groups` et `both` répondent 503. Un test fige la garantie
de 0002 dont dépend l'absence de filtre d'archivage (un espace personnel ne peut
être ni archivé ni nommé). Les cas que 0002 interdit (groupe sans nom, espace
personnel nommé) sont fabriqués en retirant `tenants_name_kind_check`, pour prouver
que le paquet ne les sert pas même sur des données corrompues.
