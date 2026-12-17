# Exécution live du banc A/B (opérateur autorisé)

**Ce runbook n'a pas été exécuté.** Le sandbox de la tâche n'avait ni cluster, ni `kubectl`, ni `helm`. `grpcurl` n'a été lancé que contre un serveur factice local (`test/grpcurl-compat.test.mjs`). Rien ci-dessous n'est une preuve. Tout ce qui touche un cluster est à la charge d'un opérateur disposant d'une autorisation explicite pour un cluster de développement dédié.

## Règles

- Cluster de développement désigné par le propriétaire du plan. Jamais un cluster partagé ou de production, jamais avec un compte administrateur partagé.
- Deux comptes OIDC de test **distincts**, non administrateurs, émis par le même fournisseur. Aucun jeton de compte de service Kubernetes.
- Le banc parle à l'écouteur d'API de kagent, rien d'autre : ni Substrate, ni Agent Server, ni fournisseur de modèle.
- `grpcurl` reçoit le bearer par `-expand-headers` et son environnement, jamais en argument : `ps` ne le montre pas. Version : toute version qui documente `-expand-headers` dans `grpcurl -help` (le banc le vérifie avant le premier appel et refuse sinon ; v1.9.4 testée). Le jeton reste lisible dans l'environnement du processus fils par le même utilisateur et root : ne pas partager l'utilisateur système du banc.
- Seul l'en-tête `authorization` est expansé. grpcurl n'échappe pas `${` : le banc refuse tout autre en-tête qui en contient.

## 1. Installer aux versions épinglées (hors de cette tâche)

Versions et digests : `../versions.lock.json`. Prérequis : section `prerequisites` (feature gates, PostgreSQL préparé, controller podcert, étiquette `ate.dev/api-access=true`, `ingressAllowedSPIFFEIDs`). Référence : `helm/README.md` de kagent v1.0.2.

Réglages kagent nécessaires à ce banc (à passer par `--set` ou un fichier de valeurs) :

```yaml
config:
  server:
    auth:
      mode: trusted-proxy      # jamais insecure
      userIdClaim: sub
controller:
  service:
    type: ClusterIP
```

Charts épinglés par digest : `helm install ... oci://ghcr.io/kagent-dev/kagent/helm/kagent --version 1.0.2` puis vérifier `helm pull ... --version 1.0.2` contre le digest du lock.

## 2. Isoler le contrôleur (NetworkPolicy, exemple non testé)

kagent ne vérifie pas la signature du jeton : tout pod qui atteint le contrôleur peut usurper n'importe qui. Avant tout essai, n'autoriser en entrée sur le port d'API que l'hôte ou le pod du banc :

```yaml
# Illustratif. Adapter les sélecteurs. Exige un plugin réseau qui applique les NetworkPolicy.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: kagent-controller-bench-only, namespace: kagent }
spec:
  podSelector: { matchLabels: { app.kubernetes.io/name: kagent, app.kubernetes.io/component: controller } }
  policyTypes: [Ingress]
  ingress:
    - from: [{ podSelector: { matchLabels: { bench: "kagent-ab" } } }]
      ports: [{ port: 8083, protocol: TCP }]
```

Vérifier ensuite qu'un autre pod n'atteint pas le port 8083. Le banc ne le teste pas.

## 3. Préparer le banc

```sh
# protoset des protos du tag épinglé (nécessite buf et git)
git clone --branch v1.0.2 --depth 1 https://github.com/kagent-dev/kagent /chemin/vierge/kagent
(cd /chemin/vierge/kagent/proto && buf build -o /chemin/protoset/kagent-v1.0.2.protoset)

export KAGENT_BENCH_LIVE=1
export KAGENT_BENCH_ENDPOINT=http://127.0.0.1:8083          # port-forward ou URL https du cluster autorisé
export KAGENT_BENCH_ALLOWED_HOSTS=127.0.0.1                  # liste exacte, sans joker
export KAGENT_BENCH_AGENT=kagent/<agent-de-test>             # namespace/nom, agent sans privilèges
export KAGENT_BENCH_PROTOSET=/chemin/protoset/kagent-v1.0.2.protoset
export KAGENT_BENCH_TOKEN_A=<jeton utilisateur A>            # ne pas écrire dans un fichier versionné
export KAGENT_BENCH_TOKEN_B=<jeton utilisateur B>
```

La garde refuse : opt-in absent, hôte hors liste, http hors boucle locale, jetons identiques ou de même émetteur/sujet, jeton de compte de service, jeton expiré.

## 4. Exécuter

```sh
node integration/kagent/bench/run.mjs --target live --out rapport-live.json --capture capture-live/
```

Le processus renvoie 0 pour `PASS`, 2 pour `BLOCKED` et 3 si la garde ou les arguments empêchent le démarrage.
Les requêtes HTTP, les flux et les appels gRPC ont une échéance de 15 secondes. Le banc arrête le processus grpcurl après 20 secondes au plus.
Un refus global de B ou la visibilité de la session de A via `all_creators` bloque la validation.
B doit pouvoir envoyer des messages, lire un flux, consulter une tâche, s’abonner et annuler sa propre tâche.

## 5. Lire le résultat

| Verdict | Décision |
|---|---|
| `PASS` | Joindre le rapport après vérification. Un essai direct du contrôleur ne suffit pas pour valider #2. Rejouer les contrôles avec les deux comptes via la gateway prévue et vérifier les refus réels avant de clôturer le ticket. |
| `BLOCKED` | Ne pas brancher de sessions réelles. Si `blockers` contient `shared_admin_required` ou `header_identity_accepted`, la délégation impose un administrateur partagé ou un en-tête d'identité : résoudre ce point avant #5 à #31. |

Le rapport porte `evidenceClass: "live"` uniquement pour cette cible.

## 6. Capturer des fixtures anonymisées

`capture-live/raw-exchanges.json` peut contenir le contenu des messages et des identifiants réels : utiliser un dossier privé neuf. Le fichier est créé en mode `0600` et le banc refuse de remplacer un fichier existant. Ne pas le versionner.

```sh
node integration/kagent/bench/anonymize-capture.mjs capture-live/raw-exchanges.json integration/kagent/fixtures/live-<date>.json
```

L’export ne conserve que les métadonnées autorisées (acteur de test, protocole, méthode, statut, nombre d’événements et classe d’erreur). Les messages, identifiants, claims et jetons sont omis. Choisir un nouveau fichier de destination. L’export refuse d’écraser un fichier existant, y compris le fichier source. Relire le résultat avant de le committer.

## 7. Points à mesurer en plus (non automatisés)

- Expiration du jeton pendant un flux ouvert (jeton de 60 s).
- Codes d'erreur réels des refus (remplacer les valeurs de remplissage de `fixtures/cross-user-denied.json`).
- Agent sans privilèges : `kubectl get pod -o yaml` de l'agent (`runAsNonRoot`, `readOnlyRootFilesystem`, `capabilities.drop: [ALL]`, pas de montage de jeton de compte de service inutile).
