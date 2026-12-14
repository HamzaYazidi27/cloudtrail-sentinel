---
name: sentinel-inference
description: Raccorder les modèles entraînés aux scores persistés par FastAPI et vérifier la parité entre calcul hors ligne et service.
---

# Prouver une inférence de bout en bout

Travaille avec un pipeline de transformation versionné partagé par entraînement et service. Le modèle supervisé peut produire un score par événement et le modèle comportemental un score par fenêtre. Pour comparer les deux, spécifie la règle d’agrégation et le moment où chaque score devient disponible. Une fenêtre de quinze minutes fermée ne pouvait pas fournir son résultat final à la première seconde.

## Protocole de contrôle

- Fige un extrait d’inférence de TrainOn distinct de TestOn. Produis une empreinte du vecteur de variables ordonné, les versions du modèle et des transformations, le périmètre, le score natif et le seuil. Conserve une liste des signaux calculables, les motifs d’abstention et les références aux événements.
- Lance un second processus sur un artefact local de confiance, avec les étiquettes retirées. Compare au calcul de référence, au stockage, à l’API et à ce qui est affiché. Fixe la tolérance numérique avant le test. Contrôle le sens du score Isolation Forest, les entrées non vues et la mise en quarantaine des valeurs non finies.
- Modifie uniquement les métadonnées interdites puis rejoue. Les caractéristiques et scores doivent rester identiques. Injecte un événement futur et vérifie l’absence d’effet sur les décisions déjà émises. Toute révision après données tardives porte une version explicite.
- Contrôle l’artefact absent, corrompu, non approuvé, incompatible ou déployé dans le mauvais périmètre. Il faut soit refuser le chargement, soit utiliser la dernière version approuvée avec indicateur de dégradation. Aucune valeur inventée. Ne charge aucun fichier pickle ou Joblib fourni par un tiers.
- Coupe le modèle puis les règles séparément dans un environnement jetable. Prouve par les scores, les lignes enregistrées et les appels au vrai prédicteur que chaque composant contribue réellement. Pour les seules règles, affiche clairement leur origine. N’affaiblis pas un signal prioritaire sur la seule foi d’un score statistique faible.

Une contribution descriptive doit être présentée comme telle. Un écart à la médiane d’une variable et son importance globale dans une forêt ne donnent pas l’explication causale d’une décision individuelle.
