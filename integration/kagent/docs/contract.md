# Contrat kagent v1.0.2 : appels, identifiants, flux

Version analysée : kagent `v1.0.2` (commit `f718be28e078327d30153460bdda8457232daa05`), SDK A2A `a2a-go v2.7.0`, protocole A2A `1.0`. Voir `../versions.lock.json`.

Classe de preuve de tout ce document : **lecture de code** sauf mention contraire. Rien n'a été observé sur un kagent en fonctionnement. Les chemins sont relatifs au dépôt `kagent-dev/kagent` au tag `v1.0.2`.

## 1. Deux surfaces sur le même écouteur

Le contrôleur sert gRPC natif, gRPC-web et HTTP sur son écouteur d'API (`server.bindAddress`, `:8083` par défaut) : `docs/architecture/a2a-transports.md`, `docs/architecture/process-configuration.md`.

| Surface | Usage dans ce plan | Auth |
|---|---|---|
| gRPC `kagent.api.v1.*` | cycle de vie des sessions, catalogue d'agents, identité courante | métadonnée `authorization: Bearer <jwt>` |
| A2A JSON-RPC sur HTTP, `POST /agents/{namespace}/{name}` | messages, flux, tâches, approbations, annulation | en-tête `Authorization: Bearer <jwt>`, `A2A-Version: 1.0` |
| A2A gRPC | équivalent ; le champ standard `tenant` vaut `namespace/name` | métadonnée, `A2A-Version` |

Le client du banc utilise A2A JSON-RPC (`bench/lib/a2a-client.mjs`) et `grpcurl` pour gRPC (`bench/lib/sessions-api.mjs`), avec le bearer passé par `-expand-headers` et l'environnement du processus, jamais en argument.

## 2. gRPC : sessions et identité

Source : `proto/kagent/api/v1/sessions.proto`, `system.proto`, `agents.proto`, `checkpoints.proto`.

| Service/méthode | Rôle pour Canvas | Notes |
|---|---|---|
| `SessionService/CreateSession` | créer une conversation | `agent{namespace,name}` requis ; `request_id` (1 à 128 car.) rend le retry idempotent ; `name` optionnel (200 car.) |
| `SessionService/GetSession` | lire une session | `session_id` UUID ; ne réveille pas le runtime |
| `SessionService/ListSessions` | historique | `all_creators` : voir `delegation.md`, **dangereux avec l'autorisateur par défaut** ; filtre `agent` ; pagination `PageRequest` |
| `SessionService/UpdateSessionName` | renommer | écriture |
| `SessionService/DeleteSession` | supprimer | `force` termine les tours en cours |
| `SessionService/RevertSession` | restaurer après crash | dernier instantané |
| `SessionService/CreateSessionShare`, `ListSessionShares`, `RevokeSessionShare` | partage lecture seule | jeton `X-Share-Token` |
| `SystemService/GetCurrentUser` | identité vue par kagent | renvoie uniquement `claims` (`google.protobuf.Struct`) : claims du proxy pour OIDC ; sert au contrôle `identity.per_user` |
| `AgentService/ListAgents` | catalogue (#13) | filtré par l'autorisateur (collection) |
| `CheckpointService/*`, `ForkSession` | fork de session | un fork reçoit un nouveau contexte et de nouvelles tâches |

Cycle de vie : les mutations sont exécutées en ligne ; après une erreur réessayable, répéter la même mutation (`CreateSession` avec le même `request_id` et la même entrée). `GetSession` observe seulement (commentaire de `sessions.proto`).

## 3. Identifiants : session, contexte, tâche, message

| Identifiant | Origine | Relation | Preuve |
|---|---|---|---|
| `session.id` (UUID v7) | `CreateSession` ou premier message sans contexte | clé de partition côté créateur | `go/core/internal/service/session/service.go` (`Create`) |
| `contextId` (A2A) | **égal** à `session.id` ; le champ `context_id` de `Session` est « équivalent à l'ID de la session » | un fork reçoit un nouvel ID | `sessions.proto`, `a2a-transports.md` |
| `taskId` | créé par kagent à chaque tour ; unique globalement | N tâches par contexte ; une réponse sans `contextId` peut résoudre la session via le seul `taskId` | `interactions.go` (`taskSession`) |
| `messageId` | fourni par le client | `(créateur, agent, messageId)` est la clé de reprise d'un premier message sans contexte : réutiliser le même `messageId` retourne la même conversation | `a2a-gateway.md` |
| `request_id` | fourni par le client | idempotence de `CreateSession` uniquement | `sessions.proto` |
| `share token` | `CreateSessionShare` | donne un accès lecture à une session, jamais la création | `share.go`, `service.go` |

Le bench vérifie `a.create_session` (contexte = session, idempotence) et `a.ids_distinct`.

## 4. A2A : méthodes et comportements

Méthodes v1 (`a2a-transports.md`) : `SendMessage`, `SendStreamingMessage`, `GetTask`, `ListTasks`, `CancelTask`, `SubscribeToTask`, `GetExtendedAgentCard`. Carte de l'agent : `GET /agents/{ns}/{name}/.well-known/agent-card.json`, authentifiée, non mise en cache publiquement. Pas de carte globale.

Formes sur le fil, lues dans `a2a-go v2.7.0` (`a2a/core.go`) :

- rôles : `ROLE_USER`, `ROLE_AGENT` ;
- états : `TASK_STATE_SUBMITTED`, `WORKING`, `INPUT_REQUIRED`, `AUTH_REQUIRED`, `COMPLETED`, `FAILED`, `CANCELED`, `REJECTED` ; terminaux : `COMPLETED`, `CANCELED`, `FAILED`, `REJECTED` ;
- réponse de flux (`StreamResponse`) : un seul parmi `task`, `message`, `statusUpdate`, `artifactUpdate` ;
- `Message` : `messageId`, `contextId`, `taskId`, `parts`, `role`, `extensions`, `metadata`.

| Besoin | Appel | Comportement documenté |
|---|---|---|
| Nouvelle conversation | `SendStreamingMessage` sans `contextId` ni `taskId` | kagent crée la session ; réutiliser le même `messageId` en cas de retry |
| Continuer | message avec `contextId` | nouvelle tâche dans le contexte |
| Flux | `SendStreamingMessage` | le runtime fournit la tâche initiale puis les mises à jour ; chaque mise à jour est persistée avant d'être émise |
| Déconnexion | fermeture du client | **n'annule pas** le runner natif ni l'écriture en base |
| Reprise | `GetTask` (état stocké) ou `SubscribeToTask` | tâche quiescente : état stocké immédiatement ; sinon tâche courante puis mises à jour. **Pas de curseur d'événements, pas de rejeu des jetons** |
| Approbation | message sur la **même** tâche et le **même** contexte, extension `https://kagent.dev/extensions/hitl/v1` (en-tête `A2A-Extensions`) | voir §5 |
| Annulation | `CancelTask` | tâche terminale : erreur ; sinon annulation |
| Notifications push | `capabilities.pushNotifications: true` | hors périmètre du plan ; JWT EdDSA signé par kagent |

Authentification de chaque appel : mêmes règles que l'API ; `X-Share-Token` ne donne que lecture de carte et de tâches, abonnement ; envoi, annulation et mutation de cycle de vie sont refusés (`session_sharing_test.go` : `PermissionDenied`).

## 5. Approbations (HITL)

Source : `docs/architecture/human-in-the-loop.md`.

1. L'agent émet un `statusUpdate` en `TASK_STATE_INPUT_REQUIRED`, dont le message de statut porte, sous la clé de l'URI d'extension, un `tool_approval_request` (`tools[]` : `id`, `call_id`, `name`, `args`) ou un `ask_user_request`.
2. Le client répond par un message sur la même tâche : `tool_approval_response` (`approvals[]` : `id`, `approved`, `rejection_reason`).
3. Le serveur rejette une réponse pour une mauvaise tâche ou un mauvais contexte, des décisions manquantes ou dupliquées, ou une opération qui n'est plus en attente.

Limite connue de la version : la liaison d'outil MCP n'expose pas de politique d'approbation par outil ; les approbations n'existent que pour les runtimes et outils qui produisent une pause. Impact : #17, #25.

## 6. Erreurs

Le [SDK A2A v2.7.0](https://github.com/a2aproject/a2a-go/blob/v2.7.0/internal/jsonrpc/jsonrpc.go#L75) associe `-32001` à `ErrTaskNotFound` et `-31403` à `ErrUnauthorized`. Le banc accepte ces réponses en HTTP 200 uniquement si l’enveloppe JSON-RPC 2.0 correspond à la requête et contient une erreur avec message, sans résultat. Les autres erreurs RPC restent indéterminées et bloquent le contrôle.

Le statut gRPC doit correspondre au [code de sortie de grpcurl](https://github.com/fullstorydev/grpcurl/blob/v1.9.4/cmd/grpcurl/grpcurl.go#L845). Un processus interrompu ne prouve aucun refus. Le banc suit [la pagination](https://github.com/kagent-dev/kagent/blob/f718be28e078327d30153460bdda8457232daa05/proto/kagent/api/v1/common.proto) avec `page.pageToken` et `page.nextPageToken`. Une boucle, une erreur en cours de lecture ou plus de 1 000 pages empêchent la validation.

Les réponses du déploiement réel restent à confirmer avec deux comptes. Le scénario crée des sessions distinctes pour l’approbation en attente et la tâche à annuler.
