# Scénario — Création suspecte de clé d'accès

> Données **synthétiques** de laboratoire. Aucun compte AWS réel n'a été utilisé.

Un compte compromis crée deux clés pour l'utilisateur alice depuis une IP inconnue à 03:14, après une activité normale la veille.

## Résultat attendu

- **IAM-003** (high) — Clé créée pour un autre utilisateur, IP inconnue, hors heures ouvrées.
- **IAM-004** (medium) — Deux clés en 20 minutes pour la même cible.
- **IAM-013** (medium) — IP jamais observée pour mallory.
