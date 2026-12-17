# Contexte de tenant par requête (issue #12, T06)

En mode géré, la route de liste des agents utilise `Scoper.Authorize` et
`Scoper.Catalog`. Chaque appel à `Run` ouvre sa propre transaction. L’adaptateur
kagent reste à raccorder. Sans autorisation amont, le catalogue reste fermé.

## Déroulement de `Scoper.Run`

1. Ouverture d'une transaction (`READ COMMITTED`).
2. Une seule requête lit le compte de l'identité vérifiée (`issuer`, `subject`),
   le tenant du chemin (`tenant.ID`) et l'adhésion de ce compte dans ce tenant.
   Rien n'est gardé entre deux requêtes : un membre retiré ou un rôle changé est
   vu par la requête suivante.
3. Politique de déploiement (`provision.Policy`) : `personal` n'expose que les
   tenants personnels, `groups` que les groupes, `both` les deux. Un tenant masqué
   par la politique reste en base, il est seulement inaccessible.
4. Lecture de l'état d'archivage du groupe, dans la même transaction (`Config.Archive`,
   `GroupArchive`, voir ci-dessous).
5. `access.Decide` (issue #9) décide. Son refus est final : refus par défaut,
   tenant personnel réservé à son titulaire, rôle, plafond kagent.
6. `set_config('gateway.tenant_id', …, true)` et `gateway.user_id`, valables pour la
   transaction seulement, puis exécution du callback.
7. `COMMIT` si le callback renvoie `nil`, sinon `ROLLBACK`. Le `Scope` est fermé.

Erreurs : un refus est `*Refusal` (`errors.Is(err, httpapi.ErrForbidden)`, `Reason`
est un code fermé sans donnée utilisateur). Un compte inconnu, un tenant inconnu
et un non membre donnent tous `not_member`. Une panne PostgreSQL, du contrôle
d'archivage ou de kagent donne `httpapi.ErrUnavailable`, avec un texte statique
et la cause accessible par `errors.Is` et `errors.As`. `Scoper.Authorize` satisfait
`httpapi.Authorizer` (action `tenant.view`).

## Ce qui empêche une lecture croisée

| Couche | Rôle |
|---|---|
| `Scope.Query`, `QueryRow`, `Exec` | Le tenant est toujours `$1`, les arguments de l'appelant commencent à `$2`. Une requête qui n'utilise pas `$1` est refusée (`ErrNoTenantFilter`). C'est un garde-fou contre l'oubli, pas un analyseur SQL. |
| Réglages `SET LOCAL` + RLS | Les réglages disparaissent au `COMMIT` ou `ROLLBACK`. Une connexion du pool réutilisée pour un autre tenant, ou hors scope, ne porte aucun tenant. Une politique RLS sur `gateway.tenant_id` limite aussi une requête qui oublie son filtre. |
| Clés composites | Les tables de ressources référencent leurs parents par `(tenant_id, id)` : une ligne ne peut pas pointer vers une ressource d'un autre tenant. |

Un `Scope` conservé après la requête échoue avec `ErrScopeClosed`, et un curseur
SQL ouvert par lui ne renvoie plus de ligne.

## Pagination et cache

- `Scope.EncodeCursor` signe une position (HMAC-SHA256, clé du `Scoper`) liée au
  tenant et au compte. Rejouer un curseur dans un autre tenant, avec un autre
  compte, modifié ou mal formé donne `ErrInvalidCursor`. La position est en plus
  refiltrée par tenant dans la requête.
- `Cache[V]` est une valeur de l'appelant, de capacité bornée, clé
  `(tenant, compte, droits, clé)`. Elle n'est lisible et écrivable que par un `Scope`
  ouvert : un compte refusé ou révoqué ne l'atteint jamais. `Invalidate(scope)`
  vide immédiatement les entrées du tenant. Appeler cette méthode avant de
  publier des données issues d’une écriture. Le cache refuse tout remplissage
  du tenant tant qu’une transaction ayant invalidé ses entrées reste ouverte,
  y compris pendant la validation ou l’annulation de cette transaction.
  Les lecteurs déjà ouverts ne peuvent plus repeupler ce cache après la purge.
  La protection est locale au processus. Pour des données modifiables entre
  réplicas, inclure une version de ressource fiable dans la clé.
- Les droits sont dans la clé : la ligne d'adhésion lue à chaque requête (rôle,
  transaction qui l'a écrite, date de création) et l'état d'archivage du groupe.
  Un retrait puis une réadmission (même avec le même rôle), une rétrogradation
  puis une remontée au rôle d'origine, un archivage puis une restauration donnent
  une autre clé : le compte relit ses données avec ses droits actuels, même si
  aucune requête n'a touché le cache entre-temps. `Set` supprime aussi les entrées
  du même compte écrites sous d'autres droits, qui ne sont plus lisibles.
- Le curseur ne contient qu'une position, refiltrée par tenant et par les droits
  du `Scope` courant : il ne transporte aucune ressource.

## Contrôle d'archivage (issue #8, migration 0002)

`GroupArchive` est le `ArchiveCheck` du schéma déployé : il lit `tenants.archived_at`
(migration 0002) dans la transaction de la requête, avec `SELECT ... FOR SHARE` sur
la ligne du tenant. Il n'est appelé que pour un groupe dont le compte est membre
et que la politique expose. Un groupe inconnu, un tenant personnel ou une erreur
refuse la requête (`unavailable`) : un état inconnu n'est jamais lu comme « actif ».
`Config.Archive` reste obligatoire (`New` refuse `nil`), l'intégrateur y passe
`tenantscope.GroupArchive`.

La gateway relit le rôle et la version de l’adhésion après la prise du verrou.
Un retrait validé pendant l’attente interdit donc tout appel au catalogue.
La route des agents limite à dix secondes le contrôle et la lecture du catalogue.
Le verrou garantit deux propriétés.

- un archivage non validé tient la ligne : la requête attend son issue puis lit
  `archived_at` (READ COMMITTED relit la ligne) et est refusée si le groupe est archivé ;
- une fois l'état « actif » lu, un archivage ne peut pas être validé avant la fin de
  la requête : aucune écriture ne passe dans un groupe archivé entre le contrôle et
  le `COMMIT`.

Un verrou partagé ne bloque pas les autres requêtes du groupe. Il fait attendre un
archivage et aussi un changement d'adhésion du groupe (le déclencheur différé de la
migration 0001 met `tenants.lock_version` à jour) jusqu'à la fin des requêtes en
cours : une requête longue doit porter une échéance de contexte. Un changement
d'adhésion ne peut donc pas être validé sous les pieds d'une requête en cours. Un
interblocage avec une écriture qui référence l'adhésion est détecté par PostgreSQL
(la requête échoue en `unavailable`, `groups/pgstore` rejoue déjà ses propres
interblocages). `SELECT ... FOR SHARE` demande le privilège `UPDATE` sur au moins une
colonne de `tenants` : le rôle de la gateway archive déjà les groupes, `UPDATE
(archived_at)` suffit pour ce contrôle.

## Route des agents

`Scoper.Authorize` est demandé pour `tenant.view`, et un groupe archivé reste
consultable (`access.Decide`). Il ne suffit donc pas pour les agents. `Scoper.Catalog`
enveloppe le catalogue kagent : chaque appel décide `agent.list` (politique,
adhésion, archivage, rôle, plafond kagent), puis appelle le catalogue réel dans le
même `Scope`, sous le verrou d'archivage. Branchement, sans toucher au routage :

```go
scoper, _ := tenantscope.New(tenantscope.Config{DB: db, Policy: policy,
    Archive: tenantscope.GroupArchive, CursorKey: key})
catalog, _ := scoper.Catalog(kagentCatalog, kagentGrants) // KagentSource
deps := httpapi.Deps{Authorizer: scoper, Catalog: catalog, /* ... */}
```

`KagentSource.Grant` (ou `KagentSourceFunc`, ou `Request.KagentLookup`) n'est appelé
qu'une fois toutes les autres règles satisfaites : kagent n'est jamais interrogé pour
un non-membre, un groupe masqué par la politique ou un groupe archivé. Ordre
d'évaluation de `Run` : identité, compte et tenant, adhésion (un non-membre reçoit
`not_member` quelle que soit la politique), politique, archivage, `access.Decide`,
kagent. Un groupe archivé donne `tenant_archived` (403) même si kagent est
indisponible.

## Prérequis pour une table de ressources

Le package ne crée aucune table. Une table qui porte des ressources de tenant doit :

```sql
-- clé primaire et références composites
PRIMARY KEY (tenant_id, id)
FOREIGN KEY (tenant_id, parent_id) REFERENCES parent (tenant_id, id)
FOREIGN KEY (tenant_id, author_id) REFERENCES memberships (tenant_id, user_id)

-- isolation par ligne, le rôle de la gateway ne doit pas être propriétaire
ALTER TABLE t ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON t
  USING (tenant_id = NULLIF(current_setting('gateway.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('gateway.tenant_id', true), '')::uuid);
```

Le rôle applicatif ne doit être ni superutilisateur, ni propriétaire des tables, ni
`BYPASSRLS` (sinon `FORCE ROW LEVEL SECURITY`). Ces contraintes vivent dans la
migration de chaque propriétaire de ressource : ce lot n'en modifie aucune.

## Tests reproductibles

Docker local requis. Le test démarre un PostgreSQL éphémère (`postgres:18-alpine`,
surchargeable avec `POSTGRES_IMAGE`) sur `127.0.0.1`, port aléatoire, mots de
passe aléatoires, sans volume, avec une base neuve migrée (0001 puis 0002, les
fichiers réels) par test et un
rôle `gw_app` non superutilisateur pour que la RLS s'applique. Le conteneur est
supprimé à la fin. Sans Docker les tests sont ignorés, sauf si
`TENANTSCOPE_PG_REQUIRED=1` (CI), où ils échouent.

```bash
cd gateway
TENANTSCOPE_PG_REQUIRED=1 go test -race -count=1 ./internal/tenantscope
```

Couverture : deux onglets du même compte dans deux tenants avec transactions
ouvertes en même temps, connexion unique réutilisée entre tenants, scope et
curseur SQL conservés, filtre `$1` et référence composite inter-tenant,
pagination keyset entrelacée entre deux tenants et curseur rejoué, cache,
adhésion relue à chaque requête, rôles et refus d'`access.Decide`, politique
`personal`/`groups`/`both`, archivage obligatoire. Pour #8 : archivage fait par
`groups/pgstore` lui-même puis lu par `GroupArchive`, route HTTP réelle des agents
(`httpapi.New`) qui refuse un groupe archivé alors que `tenant.view` l'autorise,
aucun groupe atteignable en mode `personal` (4 rôles, actif et archivé, `Authorize`,
route, `Run`), verrou d'archivage et d'adhésion, cache jamais servi après retrait,
réadmission, rétrogradation puis remontée, archivage puis restauration.

## Intégration

Dépendances à ajouter à `gateway/go.mod` (versions vérifiées avec `go mod tidy`,
`go 1.26.0`) :

```text
github.com/jackc/pgx/v5 v5.13.0
```

et ses dépendances indirectes (`pgpassfile`, `pgservicefile`, `puddle/v2`,
`golang.org/x/sync`, `golang.org/x/text`) telles que `go mod tidy` les résout.
Seuls les tests importent le pilote (`github.com/jackc/pgx/v5/stdlib`) ; la
gateway l'importe aussi pour ouvrir le `*sql.DB` qu'elle passe à `Config.DB`.

À brancher par l'intégrateur, hors de ce lot : `Scoper.Authorize` comme
`httpapi.Authorizer`, `Scoper.Catalog(catalogueKagent, sourceKagent)` comme
`httpapi.Catalog`, `tenantscope.GroupArchive` dans `Config.Archive`, la source des
droits kagent (`KagentSource`, ou `Request.Kagent` / `Request.KagentLookup` pour les
autres actions), la politique issue de `provision.ParsePolicy` et une clé de
curseur de 32 octets au moins. Le rôle de la gateway doit avoir `UPDATE
(archived_at)` sur `tenants` (déjà vrai s'il archive les groupes).

## Limites

- Les tables de ressources restent à créer.
  Les clés composites et la RLS réelles seront à écrire avec les tables de #13, #14
  et suivantes. Les tests les posent sur une table de test.
- `GroupArchive` lit la colonne de la migration 0002. Si #8 déplace l'état d'archivage,
  il faut remplacer ce `ArchiveCheck`, pas contourner `Config.Archive`.
- `Run` borne son contexte à dix secondes et conserve toute échéance plus courte.
  Les callbacks doivent respecter ce contexte. Des lectures continues risquent
  de retarder les écritures et de saturer le pool partagé avec les sessions.
- Le verrou d'archivage retarde archivages et changements d'adhésion pendant les
  requêtes en cours (voir plus haut). La fraîcheur de l'adhésion est celle de
  l'ouverture du scope, protégée par ce verrou pour les écritures SQL ; une
  connexion kagent ou un flux déjà ouvert doit être coupé par son propriétaire.
- Au démarrage, les politiques `groups` et `both` exigent le déclencheur
  `memberships_membership_invariant` actif après chaque insertion, modification
  et suppression de ligne. Le contrôle vérifie la fonction référencée, le report
  par défaut et l’absence de filtre. Le contenu de la fonction relève des migrations.
  Le rôle doit pouvoir modifier `tenants.lock_version` pour les écritures du
  déclencheur et le verrou partagé.
- Le rôle de test n'a que `SELECT` sur les tables d'identité et `UPDATE (archived_at)`
  sur `tenants` : les privilèges de production sont ceux du rôle de la gateway.
- L'adhésion est vérifiée à l'ouverture du scope. Une révocation pendant une
  requête longue prend effet à la requête suivante ; les flux et tâches longues
  doivent être coupés par leur propriétaire (issue #18).
- Les curseurs n'expirent pas ; la clé de signature ne tourne pas dans ce lot.
- Le garde-fou `$1` ne remplace pas la RLS : une requête qui mentionne `$1` sans
  l'utiliser n'est arrêtée que par la politique de ligne.
