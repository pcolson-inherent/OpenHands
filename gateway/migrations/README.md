# Migrations PostgreSQL de la gateway — fondations identité et espaces

Ce dossier porte la migration de fondation D01 (issue #4) pour les comptes,
tenants et adhésions de la gateway multi-utilisateur.

## Contenu

- `sql/0001_identity_tenancy.up.sql` : création du schéma.
- `sql/0001_identity_tenancy.down.sql` : retour arrière complet.
- `tests/run-tests.sh` : lance les tests sur un PostgreSQL temporaire isolé.
- `tests/test_0001_identity_tenancy.sql` : comportements, cas invalides et
  suppressions en cascade.
- `tests/test_0001_owner_concurrency.sh` : deux connexions concurrentes qui
  retirent deux propriétaires d'un même tenant de groupe.
- `tests/test_0001_rollback.sql` : vérifie que le retour arrière ne laisse
  aucun objet de migration.
- `tests/test_0001_reapply.sql` : vérifie une réapplication propre après retour
  arrière.

## Modèle

- `users` : compte gateway identifié par un UUID stable.
- `external_references` : référence externe OIDC d'un compte. Le couple
  `(issuer, subject)` est unique et chaque compte possède exactement une
  référence externe. Un même `subject` émis par deux `issuer` différents produit
  donc deux comptes distincts. L'email ou un autre attribut modifiable n'est
  jamais une clé d'identité.
- `tenants` : espace de type `personal` ou `group`, avec identifiant UUID stable.
  Un tenant personnel porte son propriétaire dans `personal_owner_user_id` et
  l'index unique partiel interdit un second tenant personnel pour le même
  compte. Un tenant de groupe n'a pas de propriétaire personnel.
- `memberships` : adhésion unique par couple `(tenant_id, user_id)` avec les rôles
  `owner`, `admin`, `member` et `reader`.

## Invariants garantis par PostgreSQL

- Un compte ne peut pas exister sans référence externe à la validation de la
  transaction.
- Un tenant personnel contient exactement une adhésion : celle de son
  propriétaire avec le rôle `owner`. Aucun autre compte ne peut le rejoindre et
  son type ou propriétaire est immuable.
- Un tenant de groupe doit conserver au moins un `owner` à la validation de la
  transaction ; le dernier propriétaire ne peut être retiré ou rétrogradé.
  Ajouter un second propriétaire puis transférer fonctionne dans une même
  transaction. Ce contrôle différé est sérialisé par une mise à jour réelle du
  compteur `tenants.lock_version` : deux retraits simultanés de propriétaires
  distincts ne peuvent pas valider chacun sur un instantané différent. En
  `READ COMMITTED`, le second attend puis recontrôle l'état validé et échoue ;
  en `REPEATABLE READ`, le conflit de mise à jour produit un échec de
  sérialisation (`40001`). La suppression en cascade d'un compte propriétaire
  passe par le même contrôle : retirer le dernier propriétaire est refusé et
  l'ensemble de la suppression est annulé, tandis que supprimer un tenant de
  groupe supprime ses adhésions sans bloquer.
- Les rôles invalides, doublons d'adhésion, doublons `(issuer, subject)`,
  références externes multiples pour un compte et champs émetteur/subject vides
  sont refusés.

Les invariants de propriété et d'adhésion utilisent des triggers de contrainte
différés (`DEFERRABLE INITIALLY DEFERRED`) : la création d'un tenant et de ses
adhésions peut se faire dans une même transaction, et l'état est contrôlé au
commit.

## Conversations

Aucune table de conversations ou de messages n'est créée : la gateway conserve
seulement les comptes, références externes, tenants et adhésions. Les
conversations et leur cycle de vie restent dans kagent.

## Application et retour arrière

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f sql/0001_identity_tenancy.up.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f sql/0001_identity_tenancy.down.sql
```

## Journal d'audit : 0046, refus répétés (#46)

`sql/0046_audit_denial_aggregation.up.sql` (après `0027_audit`) ajoute
`audit_denial_windows` : un compteur par (tenant, compte, opération, raison,
fenêtre) qui pointe vers l'événement de premier refus de `audit_events`
(`first_event_id`, sans clé étrangère). Le journal n'est pas modifié. Le compteur
ne peut que croître (déclencheur), ne porte que des UUID, des dates, un entier et
deux codes de syntaxe stricte, et n'est supprimé que par la purge de rétention :
un déclencheur `AFTER DELETE` sur `audit_events` retire les compteurs des
événements que la purge vient de supprimer, quelle que soit la coupure.

0046 ne remplace pas `audit_purge_before()`. La migration 0028 (plancher de
720 heures de la purge) réécrit cette fonction ; les deux migrations s'appliquent
donc dans n'importe quel ordre, et le plancher comme la purge des compteurs
tiennent dans les deux cas. `0046_audit_denial_aggregation.down.sql` supprime les
compteurs et laisse les événements ; il est rejouable et sans effet si 0027 a déjà
été annulée.

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f sql/0046_audit_denial_aggregation.up.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f sql/0046_audit_denial_aggregation.down.sql
```

Les tests (`internal/audit/pgstore/denial*_test.go`) tournent sur PostgreSQL
Docker éphémère, y compris l'ordre 0027, 0028, 0046 et l'ordre inverse.

## Tests reproductibles

Prérequis : Docker local et l'image PostgreSQL utilisée par défaut
(`postgres:18-alpine`, surchargeable avec `POSTGRES_IMAGE`).

```bash
./gateway/migrations/tests/run-tests.sh
```

Le script démarre un conteneur PostgreSQL temporaire sans port publié, attend
que le serveur final écoute sur TCP après l'initialisation du conteneur,
applique la migration sur une base vierge, exécute les tests, applique le
retour arrière, vérifie l'absence d'objets résiduels, puis réapplique la
migration. Le conteneur est supprimé à la sortie. Aucune instance PostgreSQL de
l'hôte n'est utilisée.

Les tests concurrents ouvrent deux sessions `psql` dans le conteneur. Chaque
session retire un propriétaire dans sa transaction, écrit un fichier barrière
côté serveur puis attend son pair avec un délai borné de cinq secondes avant de
valider. Les scénarios couvrent `READ COMMITTED`, `REPEATABLE READ` et la
suppression en cascade de deux comptes propriétaires.

## Limites

- Cette migration fournit le schéma de fondation ; elle n'implémente pas encore
  les sessions web, la synchronisation des groupes Keycloak, l'archivage, la
  purge, les API ou le provisionnement applicatif.
- Les invariants ne concernent que PostgreSQL local à la gateway. L'isolation
  d'exécution, les droits sur les sessions et les conversations restent du
  ressort de kagent et des lots suivants.
- En `REPEATABLE READ`, un conflit concurrent sur les propriétaires d'un tenant
  peut échouer en `40001` ; l'appelant doit alors rejouer la transaction. En
  `READ COMMITTED`, le conflit concurrent échoue en `23514`. Le verrou de
  sérialisation porte sur la ligne du tenant concerné.
