# Scénario — Activité normale

> Données **synthétiques** de laboratoire. Aucun compte AWS réel n'a été utilisé.

Une administratrice effectue des lectures et des opérations IAM légitimes (création d'un compte de service avec ReadOnlyAccess, clé créée pour elle-même depuis le réseau bureautique en heures ouvrées).

## Résultat attendu

- **IAM-005** (low) — AttachUserPolicy non administrateur : audit de faible priorité.
- **IAM-003** (none) — Clé créée par l'utilisateur pour lui-même : aucune alerte.
