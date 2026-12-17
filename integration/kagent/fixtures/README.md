# Fixtures

| Fichier | Contenu |
|---|---|
| `a2a-send-streaming.json` | envoi en flux, coupure après le premier événement |
| `a2a-resume-subscribe.json` | lecture de la tâche, réabonnement, nouveau tour dans le même contexte |
| `a2a-hitl-approval.json` | pause d'approbation et décision |
| `a2a-cancel.json` | tâche longue puis annulation |
| `grpc-sessions.json` | appels `SessionService` et `SystemService/GetCurrentUser` du propriétaire |
| `cross-user-denied.json` | tentatives de B sur la session et les tâches de A |

## Provenance

Champ `provenance` de chaque fichier :

- `synthetic-local-model` : enregistré depuis le modèle de référence local. **Ce ne sont pas des captures de kagent.** Les formes (noms de fil, enveloppes) suivent `a2a-go v2.7.0` et les protos de kagent v1.0.2 ; les codes d'erreur et textes d'erreur sont des valeurs de remplissage.
- `live-capture-anonymized` : issu d'une exécution live puis passé par `bench/anonymize-capture.mjs`. Aucun fichier de ce type n'existe encore.

## Anonymisation

Jetons et en-têtes `Bearer` remplacés par `<redacted>` ; mails par `user-N@example.invalid` ; UUID par `00000000-0000-4000-8000-00000000000N` (numérotés dans l'ordre d'apparition, stables dans le fichier) ; hôtes d'URL par `kagent.example.invalid` ; adresses IPv4 par `192.0.2.N`. Le test `test/pins-fixtures.test.mjs` échoue si un résidu subsiste.

## Régénérer

```sh
node integration/kagent/bench/record-fixtures.mjs --write
```

Le test de dérive compare les fichiers committés à un enregistrement frais. Les jetons du modèle ont des dates fixes pour que le résultat soit reproductible.
