# Scénario — Multiples échecs de connexion

> Données **synthétiques** de laboratoire. Aucun compte AWS réel n'a été utilisé.

Cinq échecs ConsoleLogin en trois minutes suivis d'une connexion réussie sans MFA : motif de password spraying suivi d'un accès.

## Résultat attendu

- **IAM-011** (high) — Série d'échecs d'authentification.
- **IAM-011** (high) — Connexion réussie sans MFA.
- **IAM-013** (medium) — IP de la connexion finale jamais observée.
