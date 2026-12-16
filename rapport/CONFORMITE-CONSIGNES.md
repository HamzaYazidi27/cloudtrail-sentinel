# Conformité aux consignes du PDF « Projets pour le contrôle continu » (2026/2027)

Checklist de vérification : chaque exigence de l'énoncé, l'état réel dans le dépôt et l'emplacement de la preuve.

## 1. Présentation (15 à 20 slides)

| Exigence | État | Emplacement |
|---|---|---|
| Plan imposé : Introduction · Problématique · Solution proposée · Architecture · Réalisation et configuration · Résultats · Limitations · Conclusion · Démonstration (7 min, entrée nouvelle non vue à l'entraînement) | ⬜ À produire | `presentation/` (contenu slide par slide ci-dessous) |
| Démonstration sur entrée nouvelle non vue à l'entraînement | ✅ Préparé | Scénario public hors `train` (lot `TestOn` ou lot public « Analyser le lot public »), `evidence/recette/acceptance.json` |

## 2. Dépôt Git versionné

| Exigence | État | Emplacement |
|---|---|---|
| Code source | ✅ | `backend/`, `frontend/`, `qa/`, `infrastructure/` |
| README d'installation (le jury doit pouvoir lancer le projet) | ✅ | `README.md` (5 commandes : `make doctor/setup/admin/up` + `Demarrer.command`) |
| Scripts d'exécution | ✅ | `Makefile`, `Demarrer.command`, `docker-compose.yml` |
| Dépendances (requirements.txt / environment.yml / Dockerfile) | ✅ | `backend/requirements.txt` (verrouillées), `frontend/package-lock.json`, `backend/Dockerfile`, `docker-compose.yml` |
| Jeux de tests | ✅ | `backend/tests/` (155 tests), `frontend/src/__tests__/` (18 tests), `data/scenarios/` (10 scénarios annotés) |

## 3. Données

| Exigence | État | Emplacement |
|---|---|---|
| Lien vers la source | ✅ | `rapport/Rapport-final.md` §2.2 + `evidence/recette/corpus.json` (URLs + SHA-256) |
| Licence ou conditions d'utilisation | ✅ | `rapport/Rapport-final.md` §2.2 (MIT pour le code ; corpus : usage recherche, pas de licence explicite à la racine) + `mission/RESSOURCES.md` |
| Description du schéma (colonnes, formats, labels) | ✅ | `rapport/Rapport-final.md` §2.2 (champs CloudTrail + `should_sample`/`attack_name` ; CSV 9 colonnes sans labels) |
| Méthode de partition train/test | ✅ | `rapport/Rapport-final.md` §2.2 (Base/Train/TestOn/CSV, disjonction eventID, étiquettes hors vecteurs, protocole figé `evidence/recette/protocole.txt`) |
| Scripts de préparation | ✅ | `mission/probes/public_data.py`, `backend/study.py train\|evaluate`, `qa/slices.py`, `Makefile` (`data-verify`, `train`, `evaluate`) |

## 4. Évaluation IA

| Exigence | État | Emplacement |
|---|---|---|
| Une baseline | ✅ | Volume (compteur fenêtre) + règles — `rapport/Rapport-final.md` §4.1 |
| L'approche principale, comparée à la baseline | ✅ | IF, RF, combinaison — Tableaux 3–4, Figures 2–3 |
| Métriques sur un jeu de test **séparé** de l'entraînement | ✅ | TestOn (24 087 événements) vs Train (4 216) — `evidence/recette/evaluation.json` |
| Analyse des erreurs et des limites | ✅ | `rapport/Rapport-final.md` §4.3–4.4 (Tableau 5 : RF=0 VP IAM/STS) |

## 5. Produit

| Exigence | État | Emplacement |
|---|---|---|
| Une interface ou une API permettant une démonstration complète | ✅ | 9 vues React (`frontend/src/pages/`) + API FastAPI (`/api/docs`) |
| Résultats et décisions tracés (logs, journal d'audit) | ✅ | Table `audit_logs` + API `/api/audit-logs`, notes d'analyste horodatées, `X-Request-ID`, `evidence/recette/` |

## 6. Rapport final

| Exigence | État | Emplacement |
|---|---|---|
| Rapport concis de 8 à 12 pages (hors annexes) | ✅ | `rapport/Rapport-final.md` / `rapport/Rapport-final.docx` (~12 pages + annexes) |
| Répartition des contributions entre les deux membres | ⬜ À compléter | Tableau 7 du rapport (placeholders `[Membre A]` / `[Membre B]`) |

## Rappels importants — respectés

- ✅ **Données uniquement publiques ou scénarios fictifs de laboratoire** — aucun scan ni test sur cible tierce ; collecte AWS désactivée (`AWS_ENABLED=false`), aucun secret dans le dépôt.
- ✅ **IA générative citant ses preuves** — toutes les métriques proviennent de `evidence/recette/*.json` et sont vérifiables via `python3.12 qa/verify.py`.
- ✅ **Priorité : application correcte, testée, compréhensible** — 155 tests pytest (couverture 87 %), 18 tests Vitest, recette Playwright/PostgreSQL/Docker, résultat modeste assumé (16 % de précision max en global) plutôt qu'un score gonflé par du data leakage.
- ✅ **Hors périmètre / gros modèles non demandés** — pas de LLM, pas de fine-tuning ; scikit-learn léger, analyse 100 % locale (aucun journal envoyé à un service de langage).

## À faire avant la soutenance

1. **Compléter les noms** (page de garde + contributions) dans `rapport/Rapport-final.md` puis `python3 rapport/build_rapport.py`.
2. **Produire les 15–20 slides** à partir de `presentation/slides.md` (contenu slide par slide prêt à coller).
3. **Préparer la démo live** : `bash ./Demarrer.command` → Sources de données → « Analyser le lot public » (4 216 événements) → 6 alertes → ouvrir l'alerte IAM-002 → note → investigation ; montrer aussi un événement **hors lot d'entraînement** (lot TestOn importé en local) pour la démonstration de 7 minutes.
4. Vérifier `python3.12 qa/verify.py` avant de pousser le dépôt.
