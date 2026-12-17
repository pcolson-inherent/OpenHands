# integration/kagent

Banc et documentation de la validation kagent (issue K01, plan multi-utilisateur). Périmètre : ce répertoire uniquement.

- Lire `README.md` puis `docs/evidence.md` avant de citer un résultat : distinguer toujours live, test local, lecture de code et hypothèse. Un test contre `bench/lib/fake-kagent.mjs` ne prouve rien sur kagent.
- Aucun déploiement, aucune commande de cluster depuis un agent. Le mode `live` du banc n'est lancé que par un opérateur autorisé (`docs/runbook-live.md`). La garde `bench/lib/guard.mjs` ne doit jamais être assouplie pour faire passer un essai.
- Versions : modifier `versions.lock.json` seulement après `node integration/kagent/bench/verify-pins.mjs`.
- Fixtures : régénérer avec `bench/record-fixtures.mjs --write`, ne pas éditer à la main. Une capture live passe par `bench/anonymize-capture.mjs`.
- Tests : `node --test 'integration/kagent/test/*.test.mjs'` (Node 24, aucune dépendance npm).
- Ne pas mettre de jeton, mail ou hôte réel dans ce répertoire.
