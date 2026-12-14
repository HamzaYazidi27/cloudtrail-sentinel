# Scénario — Politique IAM trop permissive

> Données **synthétiques** de laboratoire. Aucun compte AWS réel n'a été utilisé.

Création d'une politique avec Action:* et Resource:*, puis activation d'une version par défaut plus permissive.

## Résultat attendu

- **IAM-002** (high) — Joker sur Action et Resource.
- **IAM-006** (high) — Version v2 plus permissive activée.
