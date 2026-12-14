# Ce que la version de départ fait réellement

Ce dossier accompagne le mandat Arena. Les chiffres ci-dessous décrivent la version reçue, avant modification. Ils servent à reproduire une anomalie et à vérifier l’outillage. Ils ne constituent pas la recette de l’application à livrer.

## Contenu transféré

Le paquet contient les sources exécutables utiles de la version React et FastAPI, les règles YAML, les tests, les exemples synthétiques, la configuration type, le verrou npm, les migrations et les deux licences MIT. Dans `reference-ml/`, huit modules Python de l’ancienne édition illustrent le calcul de variables et la modélisation. L’ancienne interface, ses poids Joblib, ses corpus synthétiques d’apprentissage, les scripts de publication, les vidéos, les documents de soutenance et les anciens rapports de résultats sont exclus. Le `.gitignore` de départ exclut aussi les caches privés et poids locaux. Le README et certaines cibles du Makefile sont historiques.

## Résultats reproduits localement avant livraison du kit

| Contrôle | Résultat et limite |
| --- | --- |
| Backend historique | 136 tests réussis avec Python 3.12.13 sur la suite d’origine et une base SQLite isolée. Un avertissement de dépréciation Starlette/AnyIO. |
| Frontend historique | 18 tests réussis, compilation TypeScript et build Vite réussis. Node 26.7.0, npm 11.19.0, installation depuis le verrou avec cache hors ligne. Des avertissements de compatibilité et de maintenance restent à examiner. |
| Test additionnel sur un corpus AWS de laboratoire | 4 216 ajouts puis zéro au second import. Analyse HTTP 500 aux deux passages dans TestClient. Le compteur AWS affiche 4 216 alors que le canal est un upload. Voir `initial/api.json`. |
| Contrôle des quatre fichiers publics | 44 798 enregistrements JSON, 44 781 identifiants distincts et 26 550 lignes de CSV indépendantes. Voir `initial/corpus.json` pour les périodes et les SHA-256. |
| Essai des estimateurs en dehors de l’application | Isolation Forest entraînée sur 830 heures non vides et utilisée sur les 356 suivantes. Random Forest entraînée sur 4 216 événements et utilisée sur les 16 486 événements distincts du lot de base. Scores non constants, aucune mesure de précision. Voir `initial/ml.json`. |

Le lot de base d’ArielCyber précède le lot étiqueté d’apprentissage. Il est utilisé dans la sonde Random Forest pour vérifier le fonctionnement de la prédiction sur des données distinctes, sans prétention de validation temporelle. Le lot TestOn a été inventorié, sans servir à entraîner ou tester les prédicteurs de cette sonde. Aucune validation sur un compte AWS du propriétaire, PostgreSQL, Docker ou navigateur complet n’est revendiquée ici.

## Reproduction dans la copie du projet

Les chemins ci-dessous partent de la racine du projet. Lis les trois scripts. Le téléchargement ne vise que des fichiers publics nommés, à des commits précis. Les deux environnements Python utilisés pour les contrôles de départ étaient distincts. La version finale devra verrouiller une combinaison maintenue, compatible et effectivement testée.

```bash
# Dépendances backend installées dans un environnement jetable Python 3.12
python -m pip install -r backend/requirements.txt
(cd backend && AWS_ENABLED=false AUTH_ENABLED=false python -m pytest -q)
(cd frontend && npm ci && npm test && npm run build)

# Bibliothèque standard Python 3.11+ pour le contrôle des sources
python mission/probes/public_data.py --fetch
python mission/probes/public_data.py

# Exécuter sur la base de code historique avant toute correction
python mission/probes/initial_api.py
```

La dernière commande donne volontairement un code de sortie non nul si le défaut est présent. La sonde utilise FastAPI TestClient, une base temporaire, une authentification coupée uniquement dans le processus d’essai et aucune collecte AWS. Elle retire les labels avant import. En cas d’erreur d’intégrité, elle refait la requête pour constater séparément le statut HTTP. Elle ne doit pas devenir un moyen de désactiver la sécurité finale. Conserve sa sortie initiale et ajoute un test authentifié de non-régression.

```bash
# Environnement isolé de la sonde ML historique, Python 3.11
python -m pip install "numpy==2.2.1" "scikit-learn==1.6.1"
python mission/probes/ml_smoke.py
```

Le script ML n’enregistre aucun modèle et ne remplace pas le pipeline à développer. Pour isoler une source inaccessible, utilise `public_data.py --only train --fetch` ou `public_data.py --only csv --fetch`. La sonde ML accepte `--only iforest` ou `--only rf`. Cette dernière option requiert `train` et `base`. Les trois programmes acceptent `--cache CHEMIN` avec les quatre noms de fichiers indiqués dans `initial/corpus.json`. Ne change pas une empreinte pour contourner un défaut d’intégrité. Les fichiers d’origine ne doivent pas rester dans un espace téléchargeable ou versionné.

## Diagnostic de la panne à préserver

À l’import, `import_service.py` conserve les lignes. À l’analyse, `_refresh_identities` regroupe par plusieurs attributs, puis remplace l’ARN manquant par une valeur construite seulement avec le nom. Dans le lot testé, trois groupes sans ARN de types AWSAccount, AWSService et Unknown déclenchent une collision. `IamIdentity.arn` est unique. La transaction d’analyse échoue. En parallèle, deux routes comptent comme provenant d’AWS tout événement qui n’a pas le marqueur synthétique. La nouvelle version doit résoudre ces deux comportements indépendamment.

La correction doit conserver l’information sur les identités ambiguës, séparer les comptes et rester cohérente avec le calcul des risques et les historiques. Aucun compte perdu, aucune collision ignorée, aucun faux ARN. Références externes et conditions d’utilisation dans [RESSOURCES.md](RESSOURCES.md).
