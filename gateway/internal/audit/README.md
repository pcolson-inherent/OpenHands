# audit

Journal structuré des décisions d'accès et des événements d'administration du
mode géré (issue #27). Le cœur valide les événements et contrôle les lectures.
Le sous-paquet `pgstore` fournit le stockage PostgreSQL et la lecture des
adhésions. Les routes et la tâche de purge restent à raccorder.

## Ce qu'un événement contient

| Champ | Contenu |
|---|---|
| `ID` | UUID aléatoire attribué par le `Logger` |
| `Time` | horloge du serveur, UTC, précision microseconde (jamais fournie par l'appelant) |
| `Correlation` | identifiant de requête, hexadécimal et tirets, 16 à 64 caractères |
| `Actor` | compte gateway (`access.UserID`), jamais un sujet OIDC ni un e-mail |
| `Tenant` | tenant faisant autorité pour la ressource ; c'est aussi le journal où l'événement est lisible |
| `Operation` | une `access.Action` de la matrice, ou `audit.read` |
| `Outcome` | `allow` ou `deny` |
| `Reason` | code fermé de `access.Reason` (plus `other`, `audit_read_forbidden`, `authorizer_unavailable`) |
| `Resource` | type fermé (`tenant`, `membership`, `agent`, `session`, `audit_log`) et UUID facultatif |
| `PreviousRole`, `NewRole` | rôles avant et après, seulement pour `membership.*` et `ownership.transfer` |

Il n'y a ni message, ni carte libre, ni texte d'erreur : un prompt, un jeton, un
secret ou une adresse e-mail n'a aucun champ où s'écrire. Une valeur qui ne
respecte pas son type est refusée (`ErrInvalidEntry`), pas nettoyée. Un code de
raison bien formé mais inconnu est enregistré comme `other`.

Une tentative inter-tenant est rattachée au tenant de la ressource (celui de
`access.Request.Tenant`), pas au tenant demandé : les propriétaires du tenant
visé voient l'essai, et le demandeur n'écrit pas dans son propre journal.

## Écrire

`Logger.Record(ctx, Entry)` valide, horodate, attribue un identifiant et
appelle `Appender.Append`. `EntryFromDecision` construit l'entrée à partir
d'une `access.Request` et d'une `access.Decision`. Un appelant qui ne doit pas
agir sans trace (changement de rôle) appelle `Record` avant l'action et
s'arrête sur erreur. Si le journal ne peut pas être écrit, l'erreur est
`ErrUnavailable` ; la cause est transmise à `OnError`, pas à l'appelant.

## Lire

`Reader.List(ctx, actor, Query)` répond pour un seul tenant :

1. `Authorizer.AuthorizeRead` est appelé à chaque lecture, sans cache : un
   changement de rôle ou un retrait s'applique à la lecture suivante.
   `MembershipAuthorizer` (politique par défaut) exige une adhésion du même
   tenant et du même compte avec le rôle `owner` ou `admin`.
2. Un refus renvoie `ErrForbidden` sans donnée ni motif, et il est tracé dans
   le journal du tenant visé. Un `Authorizer` indisponible refuse aussi
   (`ErrUnavailable`) : pas de repli.
3. Une lecture autorisée est tracée (`audit.read`) avant de renvoyer des
   données ; si la trace échoue, la lecture échoue.
4. Chaque événement renvoyé par le magasin doit appartenir au tenant demandé,
   sinon `ErrIsolation` et rien n'est renvoyé.

La lecture ne dépend pas de kagent. Elle reste possible sur un tenant archivé.
Le mode local n'est pas concerné : il n'utilise pas ce paquet.

## Rétention

Une période unique pour la plateforme, en jours entiers.

- Défaut : 365 jours (valeur nulle de `Retention`).
- Bornes : 30 jours minimum (une saisie fautive ne vide pas le journal), 3650
  maximum. Hors bornes : `ErrInvalidRetention`.
- `ParseRetentionDays` lit la valeur depuis la configuration ; le nom de la
  variable d'environnement sera choisi lors du raccordement dans `config`.
- Un événement plus ancien que la période n'est plus renvoyé par `Reader`,
  même s'il est encore stocké.
- `Purge(ctx, Purger, Retention, now)` supprime les événements expirés. C'est
  une tâche de plateforme périodique, déclenchable par aucun rôle de tenant. La
  seule suppression que le magasin offre est `DeleteBefore`.

## Stockage PostgreSQL

Appliquer la migration 0027 dans le schéma `public` et la migration 0001 pour
la lecture des adhésions. Pour modifier un rôle, créer `pgstore.NewAppender(tx)`
dans la transaction de la modification. Ne valider la transaction que si
l’écriture du journal réussit. La table accepte uniquement les opérations
et motifs énumérés dans la migration. Toute extension de ces listes devra
être appliquée en base avant son utilisation par la gateway.

Accorder au rôle applicatif uniquement INSERT et SELECT sur `audit_events`.
Réserver EXECUTE sur `audit_purge_before(timestamptz)` au rôle de maintenance.
Le retour arrière supprime les événements stockés.

Depuis `gateway`, lancer `AUDIT_PG_REQUIRED=1 go test -race -count=1 ./internal/audit/...`
avec Docker pour vérifier le contrat du stockage et le cloisonnement des lectures.

## Limites connues

- Pas de route de consultation ni de câblage dans les gestionnaires.
- Un refus dont le tenant est inconnu ou invalide (par exemple
  `invalid_tenant`) n'a pas de journal de tenant où s'écrire : `Record` le
  refuse. Il reste à la journalisation technique de la plateforme.
- Un identifiant de ressource doit être un UUID canonique : les identifiants
  kagent qui n'en sont pas ne peuvent pas être consignés tels quels.
- Pas de protection contre l'inondation du journal d'un tenant par des refus
  répétés (limitation de débit à prévoir au raccordement).
- La rétention est globale, pas par tenant. Pas de signature ni de chaînage des
  événements : l'intégrité repose sur l'absence d'API de modification et sur les
  droits de la base.
