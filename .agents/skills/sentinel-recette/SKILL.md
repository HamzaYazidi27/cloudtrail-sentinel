---
name: sentinel-recette
description: Constituer les preuves de fonctionnement de CloudTrail Sentinel avant livraison, en séparant les essais locaux, les corpus publics et les vérifications AWS.
---

# Vérifier le niveau annoncé

Pars d’une copie propre, d’une base jetable vide, des fichiers verrouillés et d’aucun secret réel. Rejoue les commandes documentées. Vérifie le comportement après une interruption et un redémarrage. Les résultats initiaux dans `mission/initial/` sont des points de comparaison.

1. Enregistre par contrôle la révision ou empreinte du code, l’environnement, l’heure UTC, la commande expurgée, le code de sortie, les tests découverts, exécutés, ignorés et en échec, la source et les preuves. Conserve le premier échec et le résultat de la correction.
2. Sépare tests unitaires avec données fabriquées, PostgreSQL réel, service HTTP, navigateur, rejeu public, mesure ML et lecture AWS autorisée. Un stub AWS, un test en mémoire et une vérification des fichiers Compose n’attestent respectivement ni AWS, ni une communication réseau réelle, ni un démarrage conteneurisé.
3. Applique les états `PASS`, `FAIL`, `BLOCKED`, `NOT_RUN` ou `NA` justifié. Une suite sans tests exécutés ou une réponse vide qui ne permet pas de vérifier le traitement ne valide pas ce traitement. L’accès à un service et la réception d’événements sont deux résultats.
4. Exige un contrôle automatique de cohérence entre manifeste et artefacts réellement créés. Vérifie fichiers non vides, empreintes, rapports JUnit, valeurs finies, effectifs, absence de doubles comptes, version active et nombre d’inférences réussies. Refuse les chiffres historiques recopiés et les statuts globaux qui masquent un blocage.
5. Ajoute une recette locale pour l’opérateur autorisé. Par défaut aucun appel AWS. Les preuves exportées sont agrégées. Vérifie l’absence de données brutes, variables secrètes, chemins personnels, bases, caches et anciens modèles dans l’archive ou le diff.

Termine par une matrice des exigences, des preuves et des limites. En cas de blocage, donne la commande de reprise précise et poursuis tous les contrôles indépendants.
