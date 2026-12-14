# Scénario — Attribution de privilèges administrateur

> Données **synthétiques** de laboratoire. Aucun compte AWS réel n'a été utilisé.

Un utilisateur IAM attache la politique gérée AdministratorAccess à un compte de service, sans justification.

## Résultat attendu

- **IAM-001** (critical) — Politique administrateur attachée à une autre identité.
