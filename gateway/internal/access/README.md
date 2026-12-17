# Cœur de décision des permissions (issue #9)

Package `access` : fonction pure `Decide(Request) Decision`. Aucune entrée/sortie,
aucune route, aucun contrat réseau. Le branchement HTTP attend #6, #7 et #8.
L'appelant charge les faits depuis les stores faisant autorité (tenant,
adhésion, session, droit kagent) et les passe à `Decide`. Rien n'est lu dans la
requête du navigateur.

## Ordre d'évaluation

La première règle qui échoue refuse.

1. Refus par défaut : action inconnue, enregistrement mal formé, valeur inconnue.
2. Le tenant demandé, le tenant stocké et chaque ressource (session, cible
   d'adhésion) doivent être le même tenant.
3. L'acteur doit avoir une adhésion de ce tenant, à son nom, avec un rôle connu.
4. Un tenant personnel est réservé à son propriétaire enregistré, avec le rôle
   `owner`. Aucun autre compte, aucun autre rôle.
5. Un groupe archivé refuse toute activité sauf `tenant.view`, `membership.leave` et la répétition de `tenant.archive` par son propriétaire.
6. La matrice ci-dessous. Les actions réservées aux groupes sont refusées dans
   un tenant personnel.
7. Règles propres à l'action (créateur, partage, hiérarchie des rôles).
8. Plafond kagent : la permission effective est la plus restrictive.

## Matrice (groupe actif, ressource du demandeur)

| Action | owner | admin | member | reader | kagent requis |
|---|---|---|---|---|---|
| `tenant.view` | oui | oui | oui | oui | aucun |
| `tenant.rename` | oui | oui | non | non | aucun |
| `tenant.archive` | oui | non | non | non | aucun |
| `membership.list` | oui | oui | non | non | aucun |
| `membership.add` | oui (admin, member, reader) | oui (member, reader) | non | non | aucun |
| `membership.change_role` | oui (cible non owner, vers admin, member, reader) | oui (member et reader entre eux) | non | non | aucun |
| `membership.remove` | oui (cible non owner) | oui (member, reader) | non | non | aucun |
| `membership.leave` | non (transférer d'abord) | oui | oui | oui | aucun |
| `ownership.transfer` | oui (vers admin ou member) | non | non | non | aucun |
| `agent.list` | oui | oui | oui | oui | lecture |
| `agent.use` | oui | oui | oui | non | écriture |
| `session.create` | oui | oui | oui | non | écriture |
| `session.list` | oui | oui | oui | oui | lecture |
| `session.read` | créateur, ou partagée | idem | idem | idem | lecture |
| `session.send_message` | créateur, ou partage `contribute` | idem | idem | non | écriture |
| `session.interrupt` | créateur | créateur | créateur | non | écriture |
| `session.approve_tool` | créateur | créateur | créateur | non | écriture |
| `session.delete` | créateur | créateur | créateur | non | écriture |
| `session.share` | créateur (groupe seulement) | idem | idem | non | écriture + niveau applicable |
| `session.unshare` | créateur, ou modération si partagée | idem | créateur | créateur | écriture |

Le tenant personnel n'ouvre que `tenant.view`, `agent.*` et `session.*` sauf le
partage, et uniquement à son propriétaire.

## Hypothèses à valider

Ces choix ne viennent pas des tickets. Ils sont volontairement restrictifs et se
relâchent en changeant une ligne de `matrix.go`.

- H1. Un administrateur n'a aucun droit implicite sur une conversation privée
  d'un autre compte (lecture, message, interruption, suppression), conforme à #1.
- H2. Un partage, même `contribute`, ne donne ni interruption, ni approbation
  d'outil, ni suppression, ni repartage. L'approbation reste liée à son auteur
  (#17).
- H3. Retirer un partage est un droit du créateur, quel que soit son rôle
  actuel, et une modération de owner et admin. La modération est refusée sur une
  conversation privée : elle ne révèle rien.
- H4. Un propriétaire ne quitte pas directement. Il transfère d'abord. La garde
  du dernier propriétaire exige un comptage transactionnel qui relève de #10 et
  du trigger différé de la migration 0001.
- H5. `owner` n'est attribué que par `ownership.transfer`, vers un admin ou un
  member. `membership.add` et `membership.change_role` n'attribuent que admin,
  member ou reader. Aucun changement de son propre rôle. Un admin gère
  uniquement member et reader.
- H6. `membership.list` est réservé à owner et admin.
- H7. `tenant.rename` pour owner et admin, `tenant.archive` pour owner seul
  (#8). L'état archivé n'est pas dans la migration 0001 : l'appelant le fournit.
- H8. Un groupe archivé permet encore de le consulter et de le quitter. Le propriétaire peut répéter l’archivage sans nouvelle écriture.
- H9. Une action qui passe par kagent exige `KagentLevel` suffisant. La valeur
  zéro est `KagentUnavailable` : rien ne passe, erreur `ErrUnavailable`
  (service indisponible), sans repli. Les actions purement SQL (adhésions,
  tenant) restent décidées sans kagent. Un rôle insuffisant l'emporte sur une
  panne kagent.
- H10. Le partage est refusé si kagent déclare ne pas pouvoir appliquer le niveau
  demandé (`Kagent.MaxShare`, zéro par défaut). La forme de ce signal sera
  fixée par #2.
- H11. `Actor` est `users.id` (UUID canonique), jamais issuer/subject ni email.

## Limites

- Non branché : aucune route, aucun adaptateur vers `httpapi.Authorizer`.
- `session.list` autorise le listage du tenant. L'appelant doit filtrer chaque
  élément avec `session.read`.
- Les compteurs (dernier propriétaire, concurrence) et la révocation des flux
  actifs (#18) ne sont pas décidables ici.
- La politique `personal`/`groups`/`both` (#7) n'est pas modélisée.
- Le mode local historique n'utilise pas ce package.
