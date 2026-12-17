# Registre des preuves

Chaque énoncé du livrable, sa classe de preuve et sa source. Classes : **live** (observé pendant la tâche), **source** (lecture du code épinglé), **local** (test contre le modèle de référence, donc contre notre interprétation), **hypothèse** (ni observé ni lu). Seules les lignes **live** sont des faits observés ; aucune ne concerne le comportement de kagent.

## Observé en ligne le 2026-12-17

| Énoncé | Classe | Comment le rejouer |
|---|---|---|
| Les 11 pins de `versions.lock.json` existent et leurs digests/commits correspondent | live | `node integration/kagent/bench/verify-pins.mjs` |
| kagent 1.0.2 est le dernier stable (v1.0.1 avant ; v1.1.0-rc1 est une pré-version) | live | `api.github.com/repos/kagent-dev/kagent/releases` |
| Le dernier stable de `agent-substrate/substrate` est v1.1.0 (2026-12-15), différent de ce que kagent utilise | live | `api.github.com/repos/agent-substrate/substrate/releases` |
| Les charts `substrate*` 1.0.2 n'existent pas ; 1.0.0 et 1.0.1 existent | live | HEAD manifeste ghcr, tags `1.0.2` (404) |

## Lu dans les sources (kagent v1.0.2, `f718be2`)

| Énoncé | Source |
|---|---|
| kagent compile contre `kagent-dev/substrate` v1.0.0 via `replace go.ate.dev/substrate` | `go/go.mod` ligne 515 |
| `trusted-proxy` décode le JWT sans vérifier la signature | `go/core/internal/httpserver/auth/proxy_authn.go` (`ParseUnverified`) ; `docs/architecture/oidc-proxy-authentication.md` |
| Identité = émetteur + sujet ; `X-User-Id` / `X-Agent-Name` ignorés ; effacés par le nginx de l'UI | idem, section « Controller identity » |
| Mode par défaut `insecure` ; autorisateur par défaut `NoopAuthorizer` | `go/core/pkg/app/app.go` (`Options.resolve`) |
| Le chart ne livre pas de NetworkPolicy ; l'opérateur doit isoler le contrôleur | `oidc-proxy-authentication.md`, section « Trust boundary » |
| Sessions partitionnées par principal créateur (`GetSession(ctx, id, creator)`) | `go/core/internal/service/session/service.go` (`getAuthorized`) |
| `all_creators` exige `SessionAllCreators` ; avec Noop, autorisé | `service.go` (`List`), `go/core/pkg/auth/auth.go` (`NoopAuthorizer`), `runtimeauth/authorizer.go` (délègue aux utilisateurs) |
| Partage : jeton lecture seule ; envoi, annulation, renommage : `PermissionDenied` | `go/core/test/e2e/session_sharing_test.go`, `service.go` (`authorize`) |
| `contextId` = `session.id` ; `taskId` unique ; `messageId` clé de reprise du premier message | `sessions.proto`, `interactions.go`, `docs/architecture/a2a-gateway.md` |
| Déconnexion n'annule pas ; pas de curseur d'événements ; `SubscribeToTask` renvoie l'état courant | `a2a-gateway.md` (« Durable ordering », « Reconnect and client behavior ») |
| Approbation : `input-required` + extension HITL `https://kagent.dev/extensions/hitl/v1` ; pas de politique d'approbation par outil MCP | `docs/architecture/human-in-the-loop.md` |
| Noms de fil `ROLE_*`, `TASK_STATE_*`, `StreamResponse` | `a2a-go v2.7.0` `a2a/core.go` |
| Prérequis Kubernetes : feature gates `ClusterTrustBundle`, `ClusterTrustBundleProjection`, `PodCertificateRequest`, API `certificates.k8s.io/v1beta1`, PostgreSQL préparé, étiquette `ate.dev/api-access=true`, `ingressAllowedSPIFFEIDs` | `helm/README.md` ; `kagent-dev/substrate` `charts/substrate/README.md` à v1.0.0 |
| Valeurs par défaut du chart : `runAsNonRoot`, `readOnlyRootFilesystem`, `drop ALL` | `helm/kagent/values.yaml` lignes 78-92 |

## Testé en local (modèle de référence et serveur gRPC factice, 54 tests)

| Énoncé | Test |
|---|---|
| Le scénario A/B est cohérent : A crée, reçoit un événement, se déconnecte, reprend ; B est refusé sur 9 opérations (lecture, envoi, flux, tâche, annulation, abonnement, approbation, renommage, suppression) et ne voit pas la session dans les listes par défaut | `test/scenario.test.mjs` |
| Le banc détecte une identité par en-tête, un administrateur partagé, des sessions sans partition (3 témoins négatifs, verdict `BLOCKED`) | idem |
| Le refus global de B et la visibilité via `all_creators` bloquent le verdict. Le verdict est déterministe d'une exécution à l'autre | idem |
| La garde live refuse : sans opt-in, hôte hors liste, http hors boucle locale, identité partagée, jeton machine, jeton expiré ; aucun appel réseau ni processus avant refus | `test/lib-basics.test.mjs`, `test/cli-live.test.mjs` |
| L'adaptateur `grpcurl` construit les bons arguments, classe les erreurs, ne met aucun jeton dans argv, les échanges ni les erreurs, donne à chaque appel un environnement réduit au jeton de son identité, refuse un en-tête contenant `${` et un grpcurl sans `-expand-headers` | `test/adapters.test.mjs` |
| grpcurl v1.9.4 envoie le jeton en en-tête `authorization` via `-expand-headers` sans qu'il apparaisse dans `/proc/*/cmdline` (serveur gRPC factice sur 127.0.0.1, pas kagent ; test ignoré sans binaire) | `test/grpcurl-compat.test.mjs` |
| L'anonymisation est déterministe ; le scan de résidus détecte jeton, mail, hôte, IP, UUID | `test/adapters.test.mjs` |
| Les fixtures sont identiques à un enregistrement frais et ne contiennent aucune donnée sensible | `test/pins-fixtures.test.mjs` |

Ces tests ne disent rien de kagent : si le modèle est faux, ils restent verts.

## Lu dans les sources de grpcurl

| Énoncé | Source |
|---|---|
| `-expand-headers` existe dès v1.4.0 (présent dans `cmd/grpcurl/grpcurl.go` de v1.4.0 à v1.9.4) ; il s'applique à tous les `-H`, `-rpc-header` et `-reflect-header` | tags `v1.4.0` et `v1.9.4` de `fullstorydev/grpcurl` |
| Seul `${NOM}` est expansé ; pas d'échappement (TODO dans `ExpandHeaders`) ; variable absente : erreur | `grpcurl.go`, `ExpandHeaders` (v1.9.4) |

## Hypothèses (non vérifiées)

| Hypothèse | À vérifier par |
|---|---|
| kagent 1.0.2 se comporte en live comme le modèle sur les refus d'accès croisé et la reprise | `docs/runbook-live.md` |
| Codes d'erreur réels (gRPC et JSON-RPC) pour un accès croisé | capture live |
| Comportement d'un flux ouvert quand le jeton expire | essai live avec jeton à durée courte |
| `GetCurrentUser.claims` contient `iss` et `sub` du jeton relayé | live |
| Faire passer le relais par oauth2-proxy (vérification de signature) est compatible avec A2A en flux | essai live |
| Échange de jeton RFC 8693 vers une audience restreinte accepté par kagent | essai live |
| Un agent sans privilèges démarre avec les valeurs par défaut du chart sur le cluster cible | déploiement autorisé (hors tâche) |
| Substrate 1.0.0 du fork se comporte comme décrit sur l'isolation (fichiers, secrets, réseau) | #24 |
