# Scénario — Relation de confiance de rôle suspecte

> Données **synthétiques** de laboratoire. Aucun compte AWS réel n'a été utilisé.

La politique de confiance d'un rôle est remplacée par un Principal AWS:* ; un rôle de service EC2 légitime est créé juste après (témoin négatif).

## Résultat attendu

- **IAM-007** (critical) — Principal ouvert et absence de condition.
- **IAM-007** (none) — Le rôle de service EC2 ne doit pas déclencher d'alerte.
