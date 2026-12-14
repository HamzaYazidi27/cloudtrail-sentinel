# CloudTrail Sentinel · rapport de validation

**Version 2.0.0 · 14 décembre 2026 · Périmètre de laboratoire**

## Conclusion

L’application importe des journaux, suit leur provenance, applique les règles IAM et calcule deux scores issus de modèles entraînés localement. Le parcours complet a été exécuté avec Chrome et PostgreSQL. **La combinaison des signaux marque 87 fenêtres dont seulement 12 positives.** Elle imposerait 75 revues inutiles pour 12 fenêtres pertinentes sur ce test. La décision retenue est de conserver les modèles en observation et les règles comme origine des alertes opérationnelles.

La précision en entreprise reste inconnue. Le test public couvre des scénarios contrôlés, avec seulement six événements IAM positifs. Un verdict saisi par le navigateur pendant la recette vérifie la persistance du travail de l’analyste. Il ne constitue pas une annotation de référence.

## 1. Régression reproduite et correction

Le lot de 4 216 événements entrait en base mais l’analyse renvoyait HTTP 500 à cause d’une collision sur `iam_identities.arn`. Le tableau de bord comptait ensuite les 4 216 lignes comme une collecte AWS directe malgré la désactivation d’AWS. Les mesures [avant](evidence/recette/avant.json) et [après correction](evidence/recette/apres.json) proviennent de deux étapes SQLite distinctes. La recette finale s’appuie sur un serveur authentifié.

Les identités sont regroupées selon le type de principal, la partition, le compte, le destinataire et les identifiants stables disponibles. Une session de rôle possède une clé séparée. Une identité ambiguë reste isolée par événement. Le canal dépend du chemin d’ingestion. Un fichier téléchargé depuis le navigateur conserve le canal fichier, même si son contenu ressemble à une réponse du SDK.

La nouvelle analyse renvoie HTTP 200, crée six alertes et n’ajoute ni événement, ni nouvelle détection au deuxième passage. Un second défaut a été corrigé en recette sur les fichiers gzip ouverts en lecture-écriture par le gestionnaire multipart. La décompression force désormais le mode lecture.

## 2. Données et indépendance

Les [empreintes des quatre entrées](evidence/recette/corpus.json) ont été recalculées. Les trois archives du [jeu Cloud Log Sampling d’ArielCyber](https://github.com/ArielCyber/cloud_log_sampling/tree/18d3f248f4def592f4e86152c3fcb54506fbcbf6) représentent un environnement AWS contrôlé avec scénarios. L’[export secondaire](https://github.com/ryan91021/cloudtrail-anomaly-detection/tree/7b788813f34d1094c02871d743d62806d14ff06a) est présenté comme anonymisé par son auteur. Sa provenance précise ne peut être certifiée indépendamment.

| Source et période UTC de 2026 | Lignes | Identifiants uniques | Positifs | Usage |
|---|---:|---:|---:|---|
| Base, 18–20 février | 16 495 | 16 486 | 0 | Ajustement et calibration IF |
| Train, 27–28 avril | 4 216 | 4 216 | 541 | Entraînement RF et régression de l’application |
| TestOn, 17 février–4 avril | 24 087 | 24 079 | 2 585 | Évaluation séparée par scénarios |
| CSV, 7 janvier–25 février | 26 550 | Inconnu | Inconnu | Étude indépendante par heure UTC |

Sur 44 798 lignes CloudTrail, 17 répétitions exactes laissent **44 781 événements uniques**. Aucun eventID commun aux trois partitions. Aucune clé d’acteur stable commune entre TestOn et les lots d’entraînement selon la définition retenue. Cela ne démontre pas l’indépendance statistique des scénarios. Le corpus comporte des charges automatisées et des journées incomplètes.

Le test publié précède l’apprentissage RF. La comparaison mesure la généralisation aux scénarios du découpage publié. La seule vérification chronologique présentée pour les données étiquetées porte sur IF. Le test a fait l’objet d’un inventaire descriptif préalable. Aucune optimisation des seuils sur TestOn n’a été réalisée. Les labels restent dans un dictionnaire de mesure séparé. Ni scénario, ni identifiant d’acteur, ni eventID, ni nom du fichier n’entrent dans les vecteurs.

## 3. Modèles et décision

| Composant | Ajustement et variables | Sortie |
|---|---|---|
| Isolation Forest | 128 arbres, 256 observations par échantillon au maximum. 1 165 fenêtres stables du 18 et 19 février. Calibration sur 430 autres fenêtres du 20 février | Opposé de score_samples. Marquage au-dessus de 0,6532242341, le quantile 99 % de calibration |
| Random Forest | 96 arbres, profondeur maximale 10, minimum 3 exemples par feuille, pondération balanced_subsample. 4 216 événements et 541 positifs, tous S3 | Score de classe positive à partir de 0,5. Observation hors S3 explicitement signalée |
| Volume | Nombre d’événements dans une fenêtre du même acteur | Plus de 34 événements, seuil issu de la calibration |
| Règles | Détections de l’analyseur, attribuées à l’événement déclencheur dans le benchmark | Au moins une détection. Les risques de l’interface peuvent aussi citer des événements contributifs |
| Combinaison | Règles, IF ou RF restreinte à S3 | Un seul signal suffit à marquer la fenêtre. Classement continu par maximum des trois scores ramenés à leur échelle |

Chaque fenêtre couvre un quart d’heure UTC et un acteur stable. Variables IF ordonnées dans la [fiche](evidence/recette/train.json) — volume, actions distinctes, services distincts, proportion d’échecs, proportion d’écritures explicites, nombre d’événements IAM, sources et régions distinctes, fraction de managementEvent faux. La RF utilise un encodage binaire du service, de l’action, de la catégorie Management, de la lecture et de l’erreur. Une modalité absente du vocabulaire ne crée pas de nouvelle colonne. Les scores n’ont pas été calibrés comme probabilités de compromission.

Graine 1301, scikit-learn 1.9.1. Le [protocole initial](evidence/recette/protocole.txt) a été conservé. L’export des arbres contient uniquement des tableaux numériques, la topologie et les paramètres. L’écart maximal de l’export face à scikit-learn vaut 2,78 × 10⁻¹⁶ avec une tolérance de 10⁻¹⁰. Après ajout des contrôles structurels de chargement et d’activation, le nouvel entraînement local a reproduit l’empreinte `356f0e0cef13…` et les mêmes résultats numériques. Les deux rapports JSON peuvent différer dans l’ordre de leurs clés. L’archive issue du conteneur Linux a une autre empreinte, `5f6994da0b56…`. La matrice de confusion combinée est identique. La parité de chaque score entre ces deux systèmes n’a pas été établie.

Sur le CSV, un modèle IF distinct a utilisé 830 heures UTC non vides pour l’apprentissage et 356 pour l’inférence. Il a produit 186 scores distincts à huit décimales. L’absence de vérité terrain empêche de calculer rappel ou précision sur cet export.

## 4. Mesures par fenêtre

Une fenêtre éligible est positive dès qu’un de ses événements est étiqueté positif. Parmi les 504 fenêtres retenues, 12 sont positives et 11 mélangent des événements positifs et négatifs. La prévalence vaut 2,38 %. **42 fenêtres ont été écartées** pour identité ambiguë. Elles contiennent 36 événements positifs. Les mesures par événement, elles, gardent toutes les lignes uniques.

| Tous les services | VP | FP | FN | VN | Précision | Rappel | F1 | AP | FP / 1 000 négatifs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Règles | 1 | 18 | 11 | 474 | 5,3 % | 8,3 % | 0,065 | 0,105 | 36,6 |
| Volume | 7 | 51 | 5 | 441 | 12,1 % | 58,3 % | 0,200 | 0,396 | 103,7 |
| Isolation Forest | 8 | 53 | 4 | 439 | 13,1 % | 66,7 % | 0,219 | 0,267 | 107,7 |
| Random Forest | 8 | 42 | 4 | 450 | 16,0 % | 66,7 % | 0,258 | 0,130 | 85,4 |
| Combinaison | 12 | 75 | 0 | 417 | 13,8 % | 100 % | 0,242 | 0,096 | 152,4 |

![Courbes de précision et rappel](evidence/recette/courbes-full.svg)

L’Average Precision, notée AP, évalue le classement continu. Le volume est la meilleure référence sur cette mesure. Parmi les cinq premières fenêtres par score, le volume en retrouve quatre positives, IF deux, les règles une, RF et la combinaison zéro. Cet écart entre couverture et classement rend particulièrement risquée une automatisation fondée sur le score combiné. Les ex æquo dépendent de l’ordre chronologique du corpus.

Sur les **9 864 événements Management**, le recalcul donne 474 fenêtres retenues dont sept positives et cinq mixtes. Dix-sept fenêtres sont exclues. Les résultats changent avec la catégorie de journaux.

| Management | VP | FP | FN | VN | Précision | Rappel | F1 | AP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Règles | 1 | 18 | 6 | 449 | 5,3 % | 14,3 % | 0,077 | 0,156 |
| Volume | 2 | 31 | 5 | 436 | 6,1 % | 28,6 % | 0,100 | 0,037 |
| Isolation Forest | 1 | 20 | 6 | 447 | 4,8 % | 14,3 % | 0,071 | 0,061 |
| Random Forest | 6 | 6 | 1 | 461 | 50,0 % | 85,7 % | 0,632 | 0,470 |
| Combinaison | 6 | 42 | 1 | 425 | 12,5 % | 85,7 % | 0,218 | 0,201 |

![Comparaison en périmètre Management](evidence/recette/courbes-management.svg)

Le sous-ensemble chronologique IF du 4 avril comporte 192 fenêtres. Huit vrais positifs, un faux positif, quatre faux négatifs et 179 vrais négatifs donnent 88,9 % de précision et 66,7 % de rappel. La mesure porte sur une journée observée. Les écarts avec février signalent une forte dépendance à la période.

## 5. Erreurs et limites de la généralisation

| Service | Événements uniques | Positifs | VP RF | FP RF | VP règles | FP règles |
|---|---:|---:|---:|---:|---:|---:|
| IAM | 967 | 6 | 0 | 0 | 2 | 20 |
| STS | 474 | 2 | 0 | 0 | 0 | 0 |
| S3 | 8 866 | 2 577 | 653 | 1 201 | 0 | 0 |
| Ensemble, autres services inclus | 24 079 | 2 585 | 653 | 1 201 | 2 | 20 |

**La RF manque les six positifs IAM et les deux STS.** Une fenêtre mixte peut être signalée pour une opération S3 sans identification correcte d’un événement IAM voisin. Les critères d’une règle de conformité et les étiquettes du corpus ne désignent pas nécessairement la même cible. Un faux positif de ce tableau signifie un désaccord avec ces étiquettes.

Les 75 faux positifs de la combinaison se répartissent selon le service majoritaire en 25 S3, 18 IAM, 17 DynamoDB, 14 Lambda et 1 KMS. Les journées enregistrées du 17 février, 18 février et 4 avril comptent 8, 55 et 24 fenêtres signalées, soit 29 par journée présente. Le calendrier comporte des lacunes. Ce chiffre ne permet pas de prévoir le volume journalier d’une entreprise.

L’analyse descriptive secondaire définit un épisode comme une suite de fenêtres positives contiguës du même acteur et scénario. Vingt épisodes recoupent les douze fenêtres positives et sont tous couverts au moins une fois par la combinaison. Plusieurs scénarios partagent des fenêtres. Le délai médian de clôture théorique vaut 565,5 secondes. Il exclut le transport AWS et reflète la granularité de l’analyse. Le nombre de groupes est petit et leur indépendance reste incertaine. Un intervalle calculé en supposant chaque événement indépendant serait trompeur. Détails par type d’identité, date et épisode dans [slices.json](evidence/recette/slices.json), par service et scénario dans [evaluation.json](evidence/recette/evaluation.json).

## 6. Preuve de fonctionnement

L’API et le frontend ont été lancés sur une base PostgreSQL neuve. Playwright a piloté Chrome sans interception des réponses métier. Les 4 216 paires de scores persistées ont été confrontées au calcul hors ligne, avec contrôle des abstentions et empreintes de variables. L’écart maximal observé est zéro. Le navigateur a aussi vérifié le détail d’une prédiction, le téléchargement JSON filtré, l’annotation d’une alerte, la déconnexion et la persistance après redémarrage. La vue Modèles n’a présenté aucun débordement horizontal à 390 pixels.

**Exemple expurgé de la recette** — lot 1, événement `e374de02…`, action `CreatePolicy`, fenêtre `b132cfa7…`, modèle `356f0e0c…`, RF 0,0469 hors S3, IF 0,6432 sous son seuil. La règle IAM-002 a produit l’alerte `ALT-D0B4DC88`. L’analyste de recette l’a passée en investigation et a retrouvé sa note après redémarrage. Le statut reste une décision de test. [Trace de la jointure](evidence/recette/acceptance.json).

![Détail d’une prédiction enregistrée](evidence/recette/modeles.png)

## 7. Tests, reprise et performance

- 155 tests pytest, 18 tests Vitest, aucun échec ni saut. Couverture Python de 87 % des instructions de `app`. Un avertissement Starlette sur la dépréciation du client de test httpx demeure. La compilation TypeScript, le build Vite et le contrôle Ruff des erreurs E9, F63, F7 et F82 ont réussi. Les tests unitaires incluent des fixtures explicitement synthétiques.
- Deux attentes héritées ont évolué. La deuxième analyse inchangée traite zéro événement au lieu de réécrire les alertes. La navigation du lecteur montre les modèles et masque les paramètres. Les migrations ont été testées sur une base neuve, une ancienne base SQLite versionnée et une copie sans marque Alembic.
- Les tests PostgreSQL ont contrôlé des imports simultanés du même lot de 100 entrées, un bail expiré, l’archivage explicite et une restauration des effectifs de cinq tables. 20 702 événements restaurés. Les clients AWS de la suite de panne sont des doubles. Le redémarrage d’un collecteur relié à un compte réel reste à valider.
- Version testée sur Mac ARM64, 10 processeurs logiques, 32 Gio, Python 3.12.13, PostgreSQL 16.15 et Chrome 159. Le premier parcours de 4 216 lignes depuis le clic jusqu’au retour de l’interface a pris 2,332 secondes. Les lots suivants ont été rejoués en gzip. Une mesure par taille. Le débit porte sur les entrées reçues et la mémoire sur le RSS de l’API en fin de traitement.

| Lignes reçues | Nouvelles | Lignes analysées avec historique | Secondes | Entrées/s | RSS en Mio |
|---:|---:|---:|---:|---:|---:|
| 500 | 500 | 1 179 | 0,3050 | 1 639 | 269,6 |
| 2 000 | 1 999 | 3 295 | 1,0077 | 1 985 | 282,4 |
| 13 895 | 13 887 | 19 033 | 6,4112 | 2 167 | 271,1 |

Sur 30 lectures de la première page de 25 événements, la médiane HTTP mesurée est de 19,47 ms et le 95e centile de 20,63 ms. La base occupait 103 218 199 octets. L’analyse recharge l’historique des acteurs concernés par lots de 128. Un acteur très actif peut encore imposer un recalcul coûteux. Ces chiffres correspondent à un poste local et à une requête de lecture à la fois.

L’audit initial npm a signalé quatre entrées. Le changement de versions de React Router, Vite et de leurs dépendances a ramené ce compte à zéro. pip-audit n’a signalé aucune vulnérabilité connue dans les versions déclarées. Ces audits de dépendances ne couvrent ni l’hôte ni les images de base. Ces résultats proviennent de la recette locale préalable à la publication. Le dépôt fournit le [workflow de validation](.github/validation.yml) sous forme de modèle inactif.

## 8. Conditions d’une validation opérationnelle

Avant une décision de production, il reste à obtenir une autorisation de collecte, vérifier la couverture des journaux Management et Data, rapprocher les reçus et les événements sources, définir un budget d’alertes par service et mesurer les résultats sur une période future avec des labels indépendants. Une attention particulière doit être portée à IAM et STS, à la dérive et aux identités ambiguës. Aucun ajustement sur TestOn ne peut remplacer ce contrôle.

[Manifeste et états des contrôles](evidence/recette/manifest.json) · [Guide des commandes](README.md) · [Détails de l’exploitation](EXPLOITATION.md) · [Sources et bibliographie](mission/RESSOURCES.md)

Les courbes sont régénérables via `python3.12 qa/figures.py evidence/recette`. Les tableaux de référence proviennent des sorties JSON conservées. La méthode des forêts suit les documentations [Isolation Forest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html), [Random Forest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html) et [Average Precision](https://scikit-learn.org/stable/modules/generated/sklearn.metrics.average_precision_score.html).
