# Synchronisation des groupes Keycloak (issue #11 / T05)

Moteur de réconciliation des adhésions synchronisées à partir des groupes OIDC
vérifiés, pour la gateway en mode géré. Ce lot ajoute uniquement
`gateway/internal/groupsync/` (paquet et sous-paquet de test
`groupsynctest`). Il ne contient **ni SQL, ni migration, ni route HTTP, ni
OpenAPI**, et ne modifie ni le module gateway, ni le routeur, ni les
migrations.

## Principes

- **Claims vérifiés uniquement** : `VerifiedClaims` reprend `Issuer`,
  `Subject` et `Groups` de l'identité OIDC déjà vérifiée (#5). Aucun email,
  nom d'affichage, en-tête navigateur, query ou corps de requête n'est lu. La
  paire `(issuer, subject)` est comparée octet par octet.
- **Mapping explicite par issuer et identifiant groupe** :
  `NewMappingTable` construit une table immuable à clé exacte
  `(Issuer, GroupID)`. Aucun joker, préfixe, normalisation, `TrimSpace` ou
  changement de casse, aucun repli vers un autre issuer. Un issuer ou un groupe
  inconnu ne produit aucun droit.
- **Refus par défaut** : claims invalides refusés avant toute écriture
  (`ErrInvalidClaims`), compte non provisionné refusé sans écriture
  (`ErrAccountNotFound`), panne ou erreur inconnue du stockage réduite à
  `ErrUnavailable`. Aucun mode dégradé.
- **Plafond de rôle sans owner** : chaque mapping porte un `MaxRole` limité à
  `admin`, `member` ou `reader`. `owner` est refusé dès la construction
  (`ErrInvalidMapping`) et par le contrat de stockage (`ErrInvalidGrant`).
  Plusieurs groupes mappés vers le même tenant retiennent le rôle le plus
  élevé, sans jamais dépasser les plafonds.
- **Manuel distinct de synchronisé** : `Membership.Source` vaut `manual` ou
  `synced`. La réconciliation ne remplace que l'ensemble `synced` de
  l'utilisateur ; les lignes `manual` (y compris dans le même tenant) ne sont
  jamais modifiées ni supprimées.
- **Révocation et expiration** : chaque grant synchronisé porte
  `ExpiresAt = now + MaxValidity`. Lors d'une réconciliation, les droits
  synchronisés absents des nouveaux claims sont supprimés immédiatement.
  Sans renouvellement, `Membership.ActiveAt` et `ResolveMembership` les
  déclarent inactifs au plus tard à `ExpiresAt` (borne stricte : inactif à
  `now == ExpiresAt`). Une réconciliation réussie sur renouvellement de
  session prolonge l'expiration.
- **Aucun repli kagent** : ce paquet n'appelle ni kagent, ni un backend
  d'exécution, et ne touche pas au mode local. En mode géré, toute exécution
  reste déléguée à kagent (#1).

## Durée de validité et délai de retrait

- `DefaultMaxValidity = 15 min` et `MaxValidityCap = 15 min`.
- La configuration peut raccourcir la durée (`Options.MaxValidity`), jamais la
  dépasser ; zéro sélectionne la valeur par défaut, une valeur non positive ou
  supérieure au plafond refuse la construction du moteur.
- **Délai documenté** : au prochain renouvellement/réconciliation, un groupe
  retiré perd ses droits synchronisés immédiatement. Sans réconciliation,
  l'accès synchronisé devient inactif au plus tard **15 minutes** après la
  dernière réconciliation réussie. Une adhésion manuelle distincte reste
  active sans limite.

## API principale

```go
claims := groupsync.VerifiedClaims{Issuer: iss, Subject: sub, Groups: groups}

table, err := groupsync.NewMappingTable(groupsync.Mapping{
    Issuer:   iss,
    GroupID:  "/platform/admins",
    TenantID: tenantID,
    MaxRole:  access.RoleAdmin, // admin, member ou reader uniquement
})

engine, err := groupsync.NewEngine(store, table, groupsync.Options{
    Now:         time.Now,
    MaxValidity: 0, // 15 min par défaut, plafonné à MaxValidityCap
})

result, err := engine.Reconcile(ctx, claims)
// result.UserID, result.Grants (ensemble synchronisé appliqué)
```

Pour une décision d'accès, le caller charge les adhésions de l'utilisateur et
résout la plus forte adhésion active avant `access.Decide` (#9) :

```go
effective, ok := groupsync.ResolveMembership(memberships, tenantID, userID, now)
```

`ResolveMembership` ignore les sources inconnues, les rôles invalides, les
lignes `synced` expirées et toute ligne `synced` avec le rôle `owner`.

### Erreurs

| Sentinelle | Signification |
|---|---|
| `ErrInvalidClaims` | issuer/subject absent, blanc, trop long, UTF-8 invalide ou caractère de contrôle |
| `ErrInvalidMapping` | rôle owner/inconnu, clé invalide, tenant non canonique ou clé dupliquée |
| `ErrInvalidGrant` | grant synchronisé invalide (rôle owner/inconnu, expiry nulle, tenant non canonique, doublon) |
| `ErrAccountNotFound` | aucun compte pour la paire exacte `(issuer, subject)` |
| `ErrInvalidTarget` | tenant cible absent ou n'est pas un tenant de groupe (personnel refusé) |
| `ErrRetry` | conflit transactionnel réessayable, retourné par un adaptateur |
| `ErrUnavailable` | panne de stockage ou conflits épuisés ; la cause reste accessible par `errors.Unwrap`, jamais dans `Error()` |

## Interface de stockage atomique

Aucune implémentation SQL n'est fournie dans ce lot. Le port est :

```go
type Store interface {
    InTx(ctx context.Context, fn func(tx Tx) error) error
}

type Tx interface {
    ResolveUser(ctx context.Context, issuer, subject string) (access.UserID, error)
    ReplaceSyncedMemberships(ctx context.Context, userID access.UserID, grants []Grant) error
    ListMemberships(ctx context.Context, userID access.UserID) ([]Membership, error)
}
```

Contrat que tout adaptateur doit respecter :

1. `InTx` est atomique : une erreur de `fn` annule toutes les écritures de la
   transaction. Un conflit réessayable est signalé par `ErrRetry` ; `fn` peut
   être rejoué et ne doit produire aucun effet de bord hors transaction.
2. `ResolveUser` résout uniquement la paire exacte `(issuer, subject)`, jamais
   par email, nom ou casse approchante ; sinon `ErrAccountNotFound`.
3. `ReplaceSyncedMemberships` remplace l'ensemble `synced` de l'utilisateur en
   une opération atomique et idempotente : suppression des lignes `synced`
   absentes des grants, upsert sans doublon des grants, préservation intégrale
   des lignes `manual` du même utilisateur (y compris même tenant). Toute
   validation échoue avant tout changement observable avec les sentinelles
   `ErrInvalidGrant`, `ErrInvalidTarget` ou `ErrAccountNotFound`.
4. `ListMemberships` retourne les lignes manuelles et synchronisées (expirées
   incluses), triées de façon déterministe, ou `ErrAccountNotFound`.

Le sous-paquet `groupsynctest` fournit :

- `Memory`, implémentation en mémoire sérialisable et transactionnelle ;
- `Fixture`, extension de test pour préparer comptes, tenants et adhésions
  manuelles ;
- `RunStoreContract(t, newFixture)`, suite de conformité réutilisable par un
  futur adaptateur PostgreSQL : résolution exacte, idempotence, préservation
  manuelle, révocation, validations atomiques, rollback et concurrence sans
  doublon.

## Limites

- Pas de schéma SQL, de migration, de transaction PostgreSQL concrète ni de
  nettoyage périodique des lignes expirées (elles restent inactives et sont
  supprimées à la prochaine réconciliation ou par un job ultérieur). La clé
  primaire `(tenant_id, user_id)` de la migration #4 devra évoluer (par exemple
  avec une source dans la clé ou une table dédiée) pour matérialiser en SQL une
  ligne manuelle et une ligne synchronisée distinctes dans le même tenant ;
  ce lot n'écrit aucun SQL.
- Pas de route HTTP, de gestion de session ou d'appel au `oidc.Authenticator` :
  la réconciliation est appelée à la connexion/au renouvellement de session par
  le lot qui branchera le flux.
- Pas de vérification cryptographique du jeton ici : elle appartient à #5 ; les
  tests supposent des `VerifiedClaims` déjà vérifiés.
- Pas de hiérarchie de groupes Keycloak ni de rôles dans les claims : le groupe
  porte le mapping explicite vers un tenant et un plafond de rôle.
- L'état archivé d'un groupe et l'interdiction d'activité restent portés par
  #8/#9 ; le stockage vérifie seulement que la cible est un tenant de groupe.
- Pas d'audit (#27), pas de RLS/contexte SQL par requête (#12), pas de
  révocation des flux kagent actifs (#18) dans ce paquet.
- Pas de modification du mode local ni de kagent.

## Vérification

Exécuté sur une copie temporaire du module gateway réunissant les socles
accessibles par Git : `gateway/go.mod`, `gateway/internal/tenant` et
`gateway/internal/oidc` (#5 `173882e`), `gateway/internal/access` (#9
`06cbc61`), le schéma #4 (`1c8fefc`) servant de référence de contrat, et
`gateway/internal/groupsync` de ce lot.

```sh
go vet ./internal/groupsync/...
go test -race -count=1 ./internal/groupsync/...
```
