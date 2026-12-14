# Scénario — Activité root inhabituelle

> Données **synthétiques** de laboratoire. Aucun compte AWS réel n'a été utilisé.

Connexion console root sans MFA depuis une IP inconnue, puis création d'une clé d'accès pour un utilisateur.

## Résultat attendu

- **IAM-011** (critical) — Connexion console root sans MFA.
- **IAM-010** (critical) — Action sensible réalisée par root.
- **IAM-003** (high) — Clé créée par root pour alice.
