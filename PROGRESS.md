# État de la livraison 2.0.0

**16 décembre 2026** · Documentation de soutenance ajoutée (aucune modification applicative) : `rapport/` (Rapport-final.md/.docx, 8–12 pages, structure du référentiel M. Afouaar, figures régénérées depuis `evidence/recette/evaluation.json`), `presentation/` (18 slides .pptx + slides.md, plan imposé du PDF de consignes), `rapport/CONFORMITE-CONSIGNES.md` (checklist de conformité). Reste à compléter : noms des membres du binôme et répartition des contributions ; démonstration live de 7 minutes sur entrée hors entraînement (lot TestOn).

**14 décembre 2026** · Empreinte de la copie applicative `8f13db07d70e47321310a7f78cd56228df0310c9a672e1730ae1d35738c63efe`. Le [manifeste](evidence/recette/manifest.json) précise les versions, commandes, périmètres et entrées.

| Étape | Constat et décision |
|---|---|
| Première mesure | 4 216 lignes, erreur HTTP 500 sur l’unicité de l’ARN et compteur AWS erroné |
| Correction et migration | HTTP 200, aucune attribution AWS à partir des fichiers et aucune nouvelle alerte au deuxième passage |
| Étude et réexécution | Deux entraînements locaux, même artefact et mêmes métriques. Évaluations conservées en observation |
| Recette | 155 tests Python et 18 tests de l’interface. Tests réels PostgreSQL, navigateur, export filtré, restauration et Docker Compose |
| Installation indépendante | Lanceur exécuté dans un chemin comportant des espaces, base neuve puis relance, 4 216 puis zéro ajout |
| Vérification | Six altérations de preuves rejetées. Le dossier original reste intact |

Commandes et limites dans [README.md](README.md), [EXPLOITATION.md](EXPLOITATION.md) et [RAPPORT.md](RAPPORT.md). Le prochain contrôle externe est la validation AWS en lecture seule, uniquement après autorisation. L’évaluation métier requiert des journaux indépendants et des verdicts de référence.

La distribution Git conserve le workflow inactif dans `.github/validation.yml`. Contrôler un clone neuf avec `make verify` puis `python3.12 qa/verify.py --self-test`. Les deux empreintes du vérificateur figurent dans `evidence/distribution.json`.
