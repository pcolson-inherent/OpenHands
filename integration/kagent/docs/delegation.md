# Délégation d'identité et droits par session

Classe de preuve : **lecture de code** de kagent v1.0.2 (chemins relatifs au dépôt au tag). Aucune de ces conclusions n'a été observée sur un cluster. Le banc A/B (`../bench`) est l'instrument qui les confirmera.

## 1. Ce que kagent accepte comme identité

Source : `docs/architecture/oidc-proxy-authentication.md`, `go/core/internal/httpserver/auth/`, `go/core/pkg/app/app.go`.

| Mode (`config.server.auth`) | Comment kagent identifie l'appelant | Utilisable pour des utilisateurs ? |
|---|---|---|
| `insecure` (**défaut**) | en-tête `X-User-Id` (ou `user_id`) accepté tel quel, sans authentification | **Non.** N'importe quel appelant se dit n'importe qui. |
| `trusted-proxy` | `Authorization: Bearer <jwt>` ; identité = claim `sub` (ou `server.auth.userIdClaim`, repli `sub`) ; principal = émetteur + sujet, opaque | **Oui**, sous conditions (§2) |
| `serviceAccount` (optionnel, additif) | TokenReview Kubernetes, audience `kagent-invocation` | Non : identités machine. Refusées par le banc (`machine_identity`) |
| Actor JWT (runtime) | JWT signé par Substrate, lié à une session | Non : appels de l'agent vers kagent |

En `trusted-proxy`, `X-User-Id`, `X-Agent-Name` et `user_id` ne choisissent **pas** l'utilisateur ; le nginx de l'UI efface `X-Agent-Name` et `X-User-Id`. Le banc le contrôle (`identity.no_header_override`).

## 2. Délégation retenue : relais du bearer de l'utilisateur

```text
navigateur → gateway Go : valide émetteur, audience, signature, expiration, state, nonce
gateway → kagent        : Authorization: Bearer <jeton de CET utilisateur>, aucun X-User-Id
kagent                  : identité = émetteur|sujet, sessions partitionnées par ce principal
```

Aucun compte administrateur partagé n'intervient : chaque appel porte l'identité de l'utilisateur. Le mode `insecure` (seul moyen « d'emprunter » une identité par en-tête) est exclu. **Si la seule délégation praticable était `insecure` ou un jeton unique, K01 est bloqué** (`shared_admin_required`, `header_identity_accepted`).

Conditions, toutes à porter par #3 et #29 :

1. **kagent ne vérifie pas la signature.** `ProxyAuthenticator` appelle `ParseUnverified`. Il rejette un `exp` expiré mais n'exige pas d'`exp` et ne contrôle ni émetteur, ni audience. N'importe quel pod pouvant joindre le contrôleur peut se faire passer pour n'importe quel utilisateur avec un jeton fabriqué. La doc l'écrit : « Operators must restrict ... controller ingress ... using NetworkPolicy ». Le chart n'en livre pas. Seule la gateway doit atteindre le contrôleur.
2. **Variante de durcissement (hypothèse)** : faire passer gateway → kagent par oauth2-proxy avec `skip-jwt-bearer-tokens: true` (valeur par défaut du chart), qui vérifie signature et expiration. Non évalué ici.
3. **Retransmission du jeton** : kagent transmet le jeton reçu aux appels en amont (« Direct machine callers intentionally forward their verified inbound token »). Un jeton large (audience Keycloak générale) pourrait donc voyager vers des serveurs d'outils. Piste (hypothèse) : échange de jeton (RFC 8693) vers une audience restreinte `kagent`.
4. **Expiration** : le contrôle d'`exp` a lieu à l'arrivée ; ce qui arrive à un flux ouvert quand le jeton expire n'est pas établi. La gateway doit de toute façon fermer ses flux à l'expiration (plan #1, section 2).
5. **Pas de client avec identité forgée côté navigateur** : la gateway supprime tout en-tête d'identité entrant avant de relayer.

## 3. Granularité des droits par session

Source : `go/core/internal/service/session/service.go`, `interactions.go`, `share.go`, `design/EP-1270-scoped-authorization.md`.

| Capacité | Natif kagent v1.0.2 | Conséquence |
|---|---|---|
| Propriétaire | Chaque session est stockée sous le principal créateur. Lecture, envoi, annulation, renommage, suppression, tâches : un autre principal obtient « session introuvable » (`store.GetSession(ctx, id, creator)`) | Cloisonnement par utilisateur acquis, **sans** dépendre de l'autorisateur |
| Lister ses sessions | par défaut : seulement les siennes | OK |
| Lister celles des autres | `all_creators=true` exige le droit `SessionAllCreators` auprès de l'autorisateur. **Défaut : `NoopAuthorizer`, tout est permis** | **Fuite de métadonnées** (ids, noms, créateur) vers B. La gateway doit refuser `all_creators`. Contrôle `b.list_all_creators_hidden` : `obligation` si fuite, `pass` si refus |
| Partage | `CreateSessionShare` : jeton `X-Share-Token`, lecture de session et de tâches, abonnement ; envoi, annulation, renommage refusés ; révocable | Pas de partage de groupe natif (#15), pas de lecteur/membre (#9) : la gateway tient les tenants et rôles |
| Autorisateur configurable | Interface `Authorizer` / `CollectionAuthorizer`, **injectée seulement en embarquant kagent comme bibliothèque** (`app.Options`) | Via le chart OSS : pas de politique. Décision à prendre : construire un contrôleur avec autorisateur (hors de ce dépôt) ou tout faire dans la gateway |
| Catalogue d'agents | filtré par l'autorisateur (`Agent` list) | Sans autorisateur : tous les agents visibles ; la gateway filtre (#13) |
| Révocation de flux | non couverte | la gateway ferme les flux (#18) |

Impact sur les approbations (#17) : une approbation est un message sur la tâche ; kagent la rattache au créateur de la session. Un autre utilisateur ne peut pas répondre (`b.approval_hijack_denied`).

## 4. Décision proposée

- Utiliser `trusted-proxy`, relais du bearer de l'utilisateur, **jamais** `insecure`, jamais de jeton partagé ni d'en-tête d'identité.
- Joindre kagent uniquement depuis la gateway (NetworkPolicy), vérifier l'identité complète côté gateway.
- Refuser `all_creators` côté gateway tant que kagent tourne avec l'autorisateur par défaut.
- Porter tenants, rôles et partage de groupe dans la gateway et PostgreSQL ; ne pas compter sur kagent pour cela.
- Confirmer en live avec le banc avant de brancher des sessions réelles (#22).
