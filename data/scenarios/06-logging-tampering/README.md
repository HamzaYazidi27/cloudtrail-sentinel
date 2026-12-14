# Scénario — Tentative de réduction de la journalisation

> Données **synthétiques** de laboratoire. Aucun compte AWS réel n'a été utilisé.

Un rôle d'administration arrête un Trail, modifie sa configuration, désactive le MFA d'un utilisateur puis crée une clé d'accès.

## Résultat attendu

- **IAM-009** (critical) — StopLogging puis UpdateTrail.
- **IAM-015** (critical) — Journalisation altérée puis changement IAM.
- **IAM-012** (high) — MFA désactivé pour alice.
