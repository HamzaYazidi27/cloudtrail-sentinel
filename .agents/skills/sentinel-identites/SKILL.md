---
name: sentinel-identites
description: Diagnostiquer la collision iam_identities.arn de CloudTrail Sentinel et fiabiliser les identités, les corrélations et les migrations multi-comptes.
---

# Réparer la reconstruction des identités

Sur la version de départ, exécute `mission/probes/initial_api.py` après préparation des données. Compare les groupes formés dans `backend/app/services/analysis_service.py::_refresh_identities` avec la clé unique de `backend/app/models/db.py::IamIdentity`. Le lot de 4 216 événements expose trois groupes sans ARN qui donnent le même ARN de remplacement.

- Définis deux clés distinctes si nécessaire. La clé de l’acteur représente le principal durable. La clé de session inclut le contexte de session quand il existe. Différencie acteur, bénéficiaire, compte émetteur et compte destinataire. Un nom est un libellé.
- Isole locataire ou espace, partition AWS, compte et type. Utilise les champs documentés disponibles. Pour Identity Center, considère la paire magasin d’identités/utilisateur. Pour les rôles, distingue l’émetteur de la session. Garde l’ARN nullable. Ne crée aucun ARN fictif. En cas d’ambiguïté, conserve l’événement avec qualité d’identité dégradée et évite les rapprochements spéculatifs.
- Applique la clé aux agrégations, antériorités, corrélations, scores, clés de dédoublonnage et filtres. Teste l’égalité des horodatages. L’ordre d’un auto-incrément ne prouve aucune causalité. Évite de joindre deux actions sans preuve d’ordre quand le sens dépend de cet ordre.
- Versionne la migration depuis 0002 et traite aussi les bases créées par `create_all` sans révision. Compare le schéma avant tout marquage de version. Contrôle le nombre de lignes, les références, les statuts, les événements sans identité et la restauration d’une sauvegarde de test. Conserve la traçabilité des anciennes décisions et évite toute suppression globale.

## Tests décisifs

Rejoue deux fois le lot public dans une base neuve. Attends 4 216 ajouts puis zéro, deux analyses réussies, absence de doublons et de collecte directe attribuée à cet upload. Vérifie aussi deux comptes homonymes, deux sessions du même rôle, plusieurs acteurs inconnus, une identité de service, un changement de libellé et un événement tardif. Compare analyse incrémentale et recalcul hors ligne en neutralisant les identifiants techniques aléatoires.
