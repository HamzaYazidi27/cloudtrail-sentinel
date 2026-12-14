---
name: sentinel-evaluation
description: Concevoir le protocole de mesure des modèles de Sentinel sur les lots ArielCyber et sur des journaux CloudTrail sans étiquettes.
---

# Évaluer sans contaminer les résultats

Relis `mission/initial/corpus.json`, puis refais le contrôle des empreintes. Potentielle confusion importante, le lot TestOn est antérieur au lot train_labeled. La séparation fournie sert à une comparaison par scénarios. Une étude temporelle doit utiliser un autre protocole.

1. Isole les étiquettes en dehors de l’entrée du moteur. Établis une liste positive de variables disponibles au moment de la prédiction. Écarte les identifiants bruts, noms de fichier, marqueurs de scénario, `should_sample`, `attack_name`, `count_of_same_events`, horodatages absolus, décisions d’analystes et sorties de règles du modèle indépendant. Contrôle les artefacts de génération et d’anonymisation.
2. Déclare l’unité avant entraînement. Pour les fenêtres, agrège les étiquettes une fois la fenêtre calculée. Une fenêtre positive contient au moins un positif connu. Une fenêtre négative exige que tous les événements soient étiquetés négatifs. Conserve les inconnues hors métriques supervisées. Distingue les fenêtres mixtes. N’attribue jamais un succès événementiel à tous les événements d’une même fenêtre.
3. Isole les groupes dépendants, les périodes et les rafales. Apprends toutes les transformations dans le pli d’apprentissage. Si les classes ne permettent aucune validation indépendante défendable, fige des paramètres simples avant test et laisse le modèle en observation. Les 541 positifs S3 ne représentent pas 541 incidents indépendants.
4. Fige code, paramètres, seuils, unité, règles et politique de combinaison avant l’évaluation. Mesure sur les mêmes éléments avec les mêmes exclusions. Rapporte la couverture avant exclusion, les échecs et les abstentions. Distingue l’effet de filtrer les événements Management avant fenêtrage et celui de découper les résultats après coup.
5. Publie dénominateurs, matrice, précision, rappel, F1, Average Precision sur scores continus, alertes par période et faux positifs pour 1 000 négatifs. Étiquette toute métrique impossible comme telle. Les intervalles par groupe ou bloc exigent assez de groupes indépendants. Avec six positifs IAM dans le test brut, donne les comptes et tempère la conclusion.

Le CSV sert à une expérience distincte par heure du flux global. Il manque les identités, les identifiants d’événement et les labels. Ne fabrique aucun des trois. Aucun taux de détection ou de faux positifs à partir de ce CSV. La revue humaine d’une sélection d’alertes ne mesure pas les événements manqués.
