---
name: sentinel-investigation
description: Vérifier les parcours React de Sentinel, les autorisations par rôle et la traçabilité des décisions de sécurité.
---

# Faire aboutir une investigation dans l’interface

Joue le même dossier dans un navigateur réel, depuis un import public contrôlé jusqu’à sa réouverture après redémarrage. Fais correspondre les requêtes du navigateur, les réponses HTTP et les requêtes de contrôle de la base. Ne substitue aucune réponse sur ce parcours.

## Cas de recette

- Compte de lecture limité à son périmètre. Il filtre par période UTC, service, compte pseudonymisé, source et gravité. Les filtres résistent à la pagination et au retour depuis une fiche. Les compteurs, exports et listes ont le même périmètre.
- Analyste habilité. Il voit le motif exact, l’heure de survenue et de décision, le détail de la fenêtre, l’identité ou le motif de son absence, la qualité des données, les versions du modèle et des règles. Il ajoute un verdict motivé. Après reconnexion et réanalyse, statut et historique restent présents. Une fermeture administrative ne crée aucun label automatique.
- Administrateur. Il peut gérer l’activation des règles et connecteurs selon ses droits. Une réanalyse conserve les anciennes décisions et sépare leur version. Le refus d’une opération sensible est appliqué par le serveur, même pour un appel direct. Vérifie les interdictions de lecture, détail, export et modification hors périmètre.
- Écran vide, collecte sans résultat, accès refusé, erreur d’import partielle, source en retard, modèle en observation, modèle indisponible et seuil non validé doivent être différenciables. Aucun feu vert dérivé du seul état de santé HTTP.

Masque par défaut les identifiants sensibles à la source. Traite les champs des événements comme du texte non fiable dans l’interface et dans les exports. Teste la navigation clavier, les libellés accessibles, le contraste sans dépendance à la couleur, les largeurs mobiles et les longues valeurs. Les captures de recette doivent être expurgées et provenir de l’application réellement lancée.
