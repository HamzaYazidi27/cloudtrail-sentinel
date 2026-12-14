# Scénario — Activité légitime similaire à une activité suspecte

> Données **synthétiques** de laboratoire. Aucun compte AWS réel n'a été utilisé.

Provisionnement réel d'un stagiaire avec une politique inline restrictive et une clé créée par l'utilisateur pour lui-même, en heures ouvrées : témoin de contrôle des faux positifs.

## Résultat attendu

- **IAM-008** (none) — La politique inline est restrictive : aucune alerte.
- **IAM-003** (none) — Clé créée pour soi-même depuis une IP connue : aucune alerte.
- **IAM-005** (low) — Simple audit de modification, au plus.
