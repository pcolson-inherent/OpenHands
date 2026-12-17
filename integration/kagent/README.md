# K01 : contrat kagent, délégation d'identité et sessions

Livrable de l'issue [#2](https://github.com/pcolson-inherent/OpenHands/issues/2) du plan multi-utilisateur [#1](https://github.com/pcolson-inherent/OpenHands/issues/1). Tout vit sous `integration/kagent/`. Aucun code produit de Canvas n'est modifié, rien n'est déployé, aucun cluster n'a été contacté.

## Résultat en une page

| Question de l'issue | État | Classe de preuve |
|---|---|---|
| Versions épinglées (kagent, Substrate, charts) | Faites, digests et commits vérifiés en ligne le 2026-12-17 | **live** (registre public, API GitHub) |
| Appels gRPC (sessions) et A2A (messages, flux, approbations, annulation) documentés | Faits, avec source par ligne | **lecture de code** v1.0.2 |
| Délégation OIDC sans administrateur partagé | Supportée sur le papier : la gateway relaie le bearer de l'utilisateur, mode `trusted-proxy` | **lecture de code**, non prouvée en live |
| A démarre, reçoit un événement, reprend | Scénario écrit, vert sur le modèle local | **test local** (modèle), pas kagent |
| B ne peut ni lire ni modifier la session de A | Le modèle par défaut révèle des métadonnées et bloque la validation. La variante avec refus de `all_creators` passe. | **test local** (modèle), pas kagent |
| Fixtures anonymisées | 6 fichiers, scan de résidus automatisé | **synthétiques** (pas des captures) |

**Le critère de passage de K01 n'est pas établi.** Il exige une exécution réelle avec deux identités OIDC. Le sandbox de cette tâche n'a ni cluster, ni `kubectl`, ni `helm`, ni Go. Le banc est prêt pour cette exécution (`docs/runbook-live.md`) et refuse de tourner hors d'un périmètre explicitement autorisé.

### Constats qui changent le plan (lecture de code, à confirmer en live)

1. **kagent ne vérifie pas la signature du jeton.** En mode `trusted-proxy`, le contrôleur décode le JWT sans le vérifier. Seule la gateway (ou oauth2-proxy) valide. La sécurité dépend donc de l'impossibilité de joindre le contrôleur autrement que par la gateway. Le chart ne livre aucune NetworkPolicy. Impact : #3, #29.
2. **L'autorisateur par défaut est `Noop`.** `ListSessions(all_creators=true)` renvoie alors les sessions de tous les créateurs à n'importe quel utilisateur authentifié. L'accès direct (`GetSession`, envoi, annulation) reste cloisonné par créateur. La gateway doit interdire `all_creators`. Impact : #3, #14, #22.
3. **Pas de droits par session au-delà du créateur.** Le seul partage natif est un jeton en lecture seule (`X-Share-Token`). Pas de rôle lecteur ou membre, pas de partage de groupe. Un autorisateur configurable existe seulement si on embarque kagent comme bibliothèque, pas via le chart. Impact : #9, #14, #15.
4. **Pas de curseur d'événements.** Après une coupure, on relit la tâche (`GetTask`) ou on se réabonne (`SubscribeToTask`) : l'état courant remplace la projection, les jetons déjà émis ne sont pas rejoués. Impact : #16.
5. **Substrate : le fork, pas l'amont.** kagent v1.0.2 compile contre `kagent-dev/substrate` v1.0.0 (directive `replace`), pas contre `agent-substrate/substrate` v1.1.0 cité dans l'issue #1. Impact : #4 du plan (isolation), #24.

### Blocages et conditions de poursuite

- **Aucun blocage de principe identifié** : pas d'administrateur partagé requis par la délégation par relais du bearer. C'est une lecture de code ; le banc live tranche.
- **Bloquer la suite** (#5 à #31 branchant des sessions réelles) si le banc live échoue sur un contrôle `gate`, ou si l'identité de A et de B est identique, ou si la seule délégation praticable est le mode `insecure` (en-tête `X-User-Id` sans authentification). Le banc nomme le cas : `shared_admin_required`, `header_identity_accepted`.
- **Obligations transmises** à #3/#29 : interdire `all_creators`, supprimer tout en-tête d'identité venant du navigateur, NetworkPolicy qui ne laisse atteindre le contrôleur (ports 8083 et gRPC) que par la gateway.

## Légende des preuves

| Classe | Sens | Peut établir le critère de passage ? |
|---|---|---|
| **live** | Observé sur un service réel pendant cette tâche | Oui (seules les versions le sont ici) |
| **test local** | Exécuté contre le modèle de référence `bench/lib/fake-kagent.mjs`, qui encode la lecture de code | Non : prouve la cohérence du banc, pas le comportement de kagent |
| **lecture de code** | Déduit des sources épinglées (chemin cité) | Non |
| **hypothèse** | Non vérifié ni lu | Non |

Le rapport du banc porte `evidenceClass` (`local-model` ou `live`). Une exécution contre le modèle ne peut pas s'étiqueter `live` : l'étiquette vient de la cible.

## Contenu

```
versions.lock.json        versions, digests, commits, prérequis, ce qui n'est pas épinglé
docs/contract.md          appels gRPC et A2A, identifiants, flux, approbations, annulation, reprise
docs/delegation.md        authentification, délégation OIDC, granularité des droits, décision
docs/evidence.md          registre : chaque énoncé, sa classe de preuve, sa source
docs/runbook-live.md      exécution live par un opérateur autorisé (non exécutée ici)
bench/                    banc A/B (Node, sans dépendance npm)
fixtures/                 échanges anonymisés + README de provenance
test/                     tests node:test
AGENTS.md                 consignes locales pour la suite
```

## Commandes

```sh
# tests (modèle local, aucun réseau, aucun cluster)
node --test 'integration/kagent/test/*.test.mjs'

# modèle par défaut, code 2 attendu pour la fuite de métadonnées
node integration/kagent/bench/run.mjs --target local-model --out rapport.json

# témoins négatifs : doivent sortir en code 2
node integration/kagent/bench/run.mjs --target local-model --mode insecure-header-identity
node integration/kagent/bench/run.mjs --target local-model --mode shared-admin
node integration/kagent/bench/run.mjs --target local-model --mode leaky-sessions

# variante avec un autorisateur qui refuse all_creators (verdict PASS sans obligation)
node integration/kagent/bench/run.mjs --target local-model --authorizer deny-all-creators

# re-vérifier les versions épinglées (réseau, lecture seule)
node integration/kagent/bench/verify-pins.mjs

# régénérer les fixtures (le test de dérive échoue si elles divergent)
node integration/kagent/bench/record-fixtures.mjs --write
```

Test de compatibilité avec un vrai grpcurl (ignoré sans binaire) : `KAGENT_TEST_GRPCURL=/chemin/grpcurl node --test 'integration/kagent/test/*.test.mjs'`.

Résultat de référence au commit de livraison : 49 tests verts avec `KAGENT_TEST_GRPCURL` (47 verts et 2 ignorés sans) ; banc local `BLOCKED` (fuite via `all_creators`) ; les trois témoins négatifs `BLOCKED` ; `verify-pins` confirme les 11 pins (voir `docs/evidence.md`).

## Limites

- Aucune preuve live du comportement de kagent : sessions, flux, approbations, annulation, codes d'erreur réels, durée de vie d'un flux face à l'expiration du jeton.
- Le modèle local est notre interprétation de la source ; les codes d'erreur JSON-RPC y sont des valeurs de remplissage. Seules les décisions autoriser/refuser sont modélisées.
- L'adaptateur live des sessions passe par `grpcurl`. Le bearer n'est jamais dans les arguments : l'en-tête est `authorization: Bearer ${KAGENT_BENCH_GRPC_TOKEN}`, `-expand-headers` le résout depuis l'environnement du processus fils, qui ne contient que le jeton de l'identité concernée (et `SSL_CERT_FILE`/`SSL_CERT_DIR` s'ils existent). Vérifié avec grpcurl v1.9.4 contre un serveur gRPC factice sur 127.0.0.1 (`test/grpcurl-compat.test.mjs`), pas contre kagent. grpcurl n'échappe pas `${` : tout autre en-tête qui en contient est refusé avant le lancement. Le jeton reste visible dans `/proc/<pid>/environ` du processus fils pour le même utilisateur ou root, et dans l'en-tête HTTP envoyé par le client A2A de Node.
- Pas de test de l'« agent sans privilèges » sur cluster : seules les valeurs par défaut du chart (`runAsNonRoot`, `readOnlyRootFilesystem`, `capabilities: drop ALL`) sont lues, pas appliquées.
- Le formatage Prettier et le lint du dépôt ne couvrent que `src/` ; ce répertoire n'y est pas soumis et `node_modules` n'est pas installé dans ce worktree.
