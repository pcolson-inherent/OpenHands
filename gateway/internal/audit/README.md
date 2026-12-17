# audit

Journal structuré des décisions d'accès et des événements d'administration du
mode géré (issue #27). Le cœur valide les événements et contrôle les lectures.
Le sous-paquet `pgstore` fournit le stockage PostgreSQL et la lecture des
adhésions. La purge physique relève de la plateforme.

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

## Refus répétés : un événement, puis un décompte (#46)

Un compte qui répète un refus ne remplit pas le journal. Pour un même
**(tenant, compte, opération, raison)**, dans une **fenêtre fixe** (une heure par
défaut, alignée sur l'époque Unix donc identique sur chaque réplica) :

- le **premier refus** est écrit comme un événement ordinaire, immuable ;
- chaque **répétition** n'écrit aucune ligne du journal : elle incrémente un
  compteur (`audit_denial_windows`, migration 0046) rattaché à ce premier
  événement ;
- la fenêtre contient donc `1 + repeats` refus. La lecture du journal renvoie
  `repeat_count` (= `Event.Repeats`) et `last_repeat_at` sur le premier refus, ce
  qui rend le décompte vérifiable par l'administrateur du tenant. Les événements
  autorisés n'ont jamais de décompte.

La décision est une seule instruction SQL (`pgstore.DenialAppender`) qui insère
ou incrémente la ligne du compteur sur sa clé primaire : des refus simultanés,
du même processus ou de plusieurs réplicas, produisent exactement un événement
et un décompte exact, sans lecture suivie d'une écriture. L'événement et le
compteur sont écrits ensemble : un compteur n'existe jamais sans son premier
événement.

La clé contient le tenant **et** le compte : le trafic d'un compte ne masque le
premier refus d'aucun autre compte, ni du même compte dans un autre tenant, ni
d'une autre opération ou raison. La cible, les rôles et la corrélation ne font
pas partie de la clé et ne sont conservés que sur le premier événement.

- Mutations autorisées et lectures autorisées : une ligne chacune, dans la
  transaction de l'appelant, jamais agrégées.
- Le journal reste immuable : aucune ligne n'est modifiée, seul le compteur
  progresse (un déclencheur refuse toute baisse ou tout changement de clé). La
  réponse à un refus est la même, que le journal fonctionne, que le refus soit
  le premier ou le centième, ou que le stockage soit en panne.
- **Métriques** (`audit.Metrics`, `audit.Counters`) : `DenialRecorded` (premier
  refus écrit), `DenialAggregated` (répétition comptée) et `WriteFailed(allow|deny)`
  (écriture impossible) sont trois compteurs distincts : un refus agrégé est le
  journal qui limite une rafale, une écriture échouée est une panne. Aucune
  métrique ne porte de compte, de tenant ni de champ d'entrée. La gateway les
  journalise (« audit journal counters », cumulés depuis le démarrage, niveau
  `WARN` si une écriture a échoué) ; elle ne monte aucun point de terminaison.
- Rétention : le compteur vit et disparaît avec le premier événement qu'il
  compte (déclencheur `AFTER DELETE` de `audit_events`, voir la migration 0046),
  sans toucher à `audit_purge_before()`. Les répétitions sont datées par leur
  fenêtre : elles partent au plus une fenêtre (une heure par défaut) avant que
  leur propre âge n'atteigne la période de rétention.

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

La lecture ne dépend pas de kagent. La route refuse les espaces personnels et les groupes archivés.
Le mode local n'est pas concerné : il n'utilise pas ce paquet.

## Rétention

Une période unique pour la plateforme, en jours entiers.

- Défaut : 365 jours (valeur nulle de `Retention`).
- Bornes : 30 jours minimum (une saisie fautive ne vide pas le journal), 3650
  maximum. Hors bornes : `ErrInvalidRetention`.
- La gateway lit `GATEWAY_AUDIT_RETENTION_DAYS` au démarrage.
- Un événement plus ancien que la période n'est plus renvoyé par `Reader`,
  même s'il est encore stocké.
- `Purge(ctx, Purger, Retention, now)` supprime les événements expirés. C'est
  une tâche de plateforme périodique, déclenchable par aucun rôle de tenant. La
  seule suppression que le magasin offre est `DeleteBefore`.

## Stockage PostgreSQL

Appliquer la migration 0027 dans le schéma `public`, la migration 0046 (compteurs
des refus répétés, après 0027) et la migration 0001 pour la lecture des
adhésions. 0046 est indépendante de 0028 (plancher de 30 jours de la purge) : les
deux s'appliquent dans n'importe quel ordre. Pour modifier un rôle, créer `pgstore.NewAppender(tx)`
dans la transaction de la modification. Ne valider la transaction que si
l’écriture du journal réussit. La table accepte uniquement les opérations
et motifs énumérés dans la migration. Toute extension de ces listes devra
être appliquée en base avant son utilisation par la gateway.

Accorder au rôle applicatif uniquement INSERT et SELECT sur `audit_events`, et
SELECT, INSERT et UPDATE sur `audit_denial_windows` (jamais DELETE ni TRUNCATE).
Réserver EXECUTE sur `audit_purge_before(timestamptz)` au rôle de maintenance.
Le retour arrière supprime les événements stockés.

Depuis `gateway`, lancer `AUDIT_PG_REQUIRED=1 go test -race -count=1 ./internal/audit/...`
avec Docker pour vérifier le contrat du stockage et le cloisonnement des lectures.

## Limites connues

- Les identifiants de ressource doivent être des UUID. Les identifiants
  kagent qui n'en sont pas ne peuvent pas être consignés tels quels.
- Les refus répétés sont bornés par clé (tenant, compte, opération, raison) et
  par fenêtre, pas globalement : un compte qui varie le tenant visé (identifiants
  aléatoires, sans journal lisible) ou, à tenant fixe, l'opération et la raison,
  obtient un premier événement par combinaison et par fenêtre. Le nombre de
  combinaisons d'opérations et de raisons est fini ; celui des tenants ne l'est
  pas, d'où la limitation de débit à l'entrée, toujours nécessaire.
- Les répétitions comptées n'ont ni heure, ni corrélation, ni cible propres :
  seuls leur nombre et l'heure de la dernière sont conservés.
- La rétention est globale, pas par tenant. Pas de signature ni de chaînage des
  événements : l'intégrité repose sur l'absence d'API de modification et sur les
  droits de la base.
