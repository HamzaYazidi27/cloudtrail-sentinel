# Scénario — Corrélation de plusieurs actions

> Données **synthétiques** de laboratoire. Aucun compte AWS réel n'a été utilisé.

Création d'une clé puis attachement de privilèges administrateur en 12 minutes, puis politique inline très large : séquence caractéristique d'une escalade.

## Résultat attendu

- **IAM-003** (medium) — Clé créée pour un autre utilisateur.
- **IAM-001** (critical) — AdministratorAccess attaché à svc-bot.
- **IAM-014** (critical) — Séquence clé → politique privilégiée (SEQ-001).
- **IAM-008** (high) — Politique inline avec jokers.
