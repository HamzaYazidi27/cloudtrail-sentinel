# CloudTrail Sentinel 2

Analyse locale de journaux CloudTrail, détection par règles IAM et scores de deux modèles scikit-learn. L’application démarre avec une base vide. Les données publiques ne sont importées qu’à la demande. Le mode livré est **laboratoire avec authentification**. La collecte AWS est désactivée.

[Rapport et chiffres](RAPPORT.md) · [Exploitation et AWS](EXPLOITATION.md) · [Preuves](evidence/recette/manifest.json) · [Recette navigateur](evidence/recette/acceptance.json) · [Références](mission/RESSOURCES.md)

![Tableau de bord après le lot de recette](evidence/recette/tableau.png)

## Ouvrir sur Mac ou Linux

Clonez le dépôt ou décompressez son archive dans un dossier accessible en écriture. À la racine du projet, double-cliquez sur **Demarrer.command** sur Mac ou lancez la commande suivante dans un terminal.

```bash
bash ./Demarrer.command
```

Le lanceur portable utilise uv ou Python 3.12 avec venv. La première exécution autonome télécharge les versions verrouillées et quatre fichiers publics, sauf si le cache correspondant est fourni. Réserver quelques minutes. L’interface compilée est incluse. Aucun compte cloud ou jeton de modèle n’est requis.

1. Choisir un mot de passe de 14 à 256 caractères pour **admin** et le saisir deux fois. Le terminal masque la saisie.
2. Ouvrir [127.0.0.1 sur le port 8765](http://127.0.0.1:8765) si le navigateur ne s’ouvre pas. Garder le terminal ouvert.
3. Aller dans **Sources de données** et sélectionner **Analyser le lot public**. Sur une base vide, le lot de régression contient 4 216 événements. La recette a produit 6 alertes de règles. Une répétition doit ajouter zéro événement.
4. Ouvrir **Modèles et évaluations**, rechercher `e374de02` et déplier la ligne `CreatePolicy`. Le score RF est hors du domaine S3 appris. Comparer le score IF et la règle IAM-002. Dans **Alertes de sécurité**, ouvrir la détection, écrire une note sans donnée sensible et passer en investigation. L’identifiant d’alerte est régénéré sur chaque base neuve.
5. Se déconnecter et quitter via Ctrl+C dans le terminal. Relancer pour retrouver les données. Les notes de la recette ne sont jamais injectées dans l’installation.

Si le port est pris, utiliser `SENTINEL_PORT=8766 bash ./Demarrer.command`. En cas de refus macOS, ouvrir le terminal dans le dossier du projet et utiliser la commande Bash ci-dessus. Le répertoire `.sentinel-private` contient la base locale, la clé de pseudonymisation, les modèles et le cache. En conserver une sauvegarde privée. Ne jamais partager le dossier après usage sans retirer l’état local.

## Inspecter la livraison

```bash
python3.12 qa/verify.py
python3.12 qa/verify.py --self-test
```

Le premier contrôle valide le code, le frontend livré, les empreintes des preuves, les comptes de tests, la cohérence des métriques, les prédictions et la provenance. Le second altère six copies temporaires et exige six rejets. Ce contrôle détecte des incohérences. Le manifeste ne comporte pas de signature externe. L’exécuter avant de modifier le code ou de recompiler l’interface.

La distribution Git conserve le manifeste de la recette originale. Elle déplace uniquement le workflow hors du dossier actif et adapte le vérificateur pour reconnaître les deux emplacements. Le [relevé de distribution](evidence/distribution.json) indique les empreintes des deux versions du vérificateur. La comparaison contrôle la version distribuée puis restitue le chemin du workflow et l’empreinte du vérificateur de la recette. Le code applicatif et les résultats restent identiques.

## Construire et tester depuis les sources

Prérequis de développement sous macOS ou Linux ARM64 ou x86-64 avec Python 3.12, Node 24 ou 26, npm et Make. Seule l’exécution locale Apple Silicon et Linux ARM64 dans Docker a été passée en recette. Les chemins contenant des espaces sont acceptés par le lanceur.

```bash
make doctor
make setup
make train
make evaluate
make admin
make up
```

`doctor` vérifie aussi la présence des outils client PostgreSQL pour la recette complète. `make setup` installe les dépendances et recompile React. `make admin` effectue les migrations et crée le compte initial de la même base SQLite que le lanceur. Les modèles sont exportés en JSON numérique compressé. Les scores restent en observation. Les nouvelles mesures sont écrites sous `evidence/local` sans remplacer celles de la livraison.

```bash
make test
make replay-public
make replay-public
make analyze
python3.12 qa/figures.py evidence/local
```

Pour Ruff et pip-audit, installer les outils séparément, par exemple via `uv tool install ruff` et `uv tool install pip-audit`. Exécuter `make lint audit`. La recette longue utilise une instance **de test** PostgreSQL 16, le client de même version, un rôle autorisé à créer des bases temporaires et Chrome ou Chromium. Indiquer son socket ou hôte avec `PGHOST` et, si nécessaire, `PGPORT`, `PGUSER` et le mécanisme local de connexion libpq. Ne jamais pointer cette recette vers un serveur de production.

```bash
.venv/bin/python -m playwright install chromium
make e2e
make compose-test
```

`make test-postgres` est un synonyme de `make e2e`. Les scripts choisissent des noms aléatoires, exécutent les tests et suppriment uniquement leurs bases et volumes de recette. Le parcours API et navigateur utilise des événements publics sans étiquette, un vrai serveur Uvicorn et une base neuve. Les tests unitaires de panne des connecteurs utilisent des doubles explicitement identifiés. Le [workflow de validation](.github/validation.yml) est fourni **inactif**. Pour l’activer avec le droit GitHub `workflow`, déplacer ce fichier vers `.github/workflows/validation.yml`, puis valider et pousser le changement. Les tests locaux fonctionnent indépendamment de GitHub Actions.


## Repères dans le code

| Emplacement | Fonction |
|---|---|
| `backend/app/services/ingest.py` et `identity.py` | Lecture bornée, reçus, pseudonymisation, identités et sessions |
| `backend/app/services/detection` et `backend/rules` | Règles, séquences et facteurs de risque |
| `backend/study.py` et `backend/app/services/ml.py` | Entraînement, export numérique, évaluation, calcul des prédictions |
| `backend/app/worker.py` | File persistante, lecture optionnelle, pagination et reprise |
| `backend/manage.py` et `backend/alembic` | Migrations, comptes, analyse, rétention et retour arrière |
| `frontend/src` et `frontend/dist` | React, TypeScript et édition compilée |
| `qa` et `evidence/recette` | Recette PostgreSQL, Docker, installation propre, contrôles et captures |
| `mission` et `.agents/skills` | Mandat initial, documentation des corpus, procédures et liens |
| `data`, `scripts` et `reference-ml` | Cas de tests hérités et références historiques. Aucune dépendance du serveur en exploitation |

Les anciennes promesses, chiffres et instructions du mandat ou de la référence historique décrivent le point de départ. Les constats actuels figurent dans le [rapport](RAPPORT.md). Les licences du projet et de la référence sont conservées. Les journaux bruts et les modèles historiques exécutables ne sont pas redistribués.
