# CloudTrail Sentinel — Supports de soutenance (18 slides)

> Contenu slide par slide, prêt à coller dans PowerPoint/Google Slides. La version générée est `CloudTrail-Sentinel-Soutenance.pptx` (régénérable : `python3 presentation/build_presentation.py`).
> **Avant la soutenance :** remplacer `[Membre A]`, `[Membre B]` et `[Nom Prénom]`.

---

## Slide 1 — Titre

**CloudTrail Sentinel**
*Analyse locale des journaux AWS CloudTrail — Détection par règles IAM et évaluation de modèles d'apprentissage automatique*

Projet de contrôle continu — Intelligence Artificielle pour la Cybersécurité
Binôme : [Membre A] · [Membre B] — Encadrant : [Nom Prénom]
Soutenance : semaine du 21 décembre 2026 · Année 2026/2027
Dépôt : github.com/HamzaYazidi27/cloudtrail-sentinel

---

## Slide 2 — Sommaire

1. Introduction — contexte et enjeux de la sécurité cloud
2. Problématique et objectifs
3. Solution proposée — détection multi-signal
4. Données et protocole d'évaluation
5. Architecture et technologies
6. Réalisation et configuration (installation, tests)
7. Résultats d'évaluation et analyse des erreurs
8. Limitations et perspectives
9. Conclusion
10. Démonstration (7 minutes)

---

## Slide 3 — Introduction

- AWS CloudTrail = journal de contrôle natif : trace chaque appel d'API (IAM, S3, STS, …)
- Un attaquant cherche classiquement : escalade de privilèges → backdoors → désactivation de la surveillance (StopLogging) → pérennisation
- Motifs MITRE ATT&CK : Initial Access · Privilege Escalation · Persistence · Defense Evasion
- Volume massif d'événements, majoritairement légitimes → signaux suspects rares, noyés dans le bruit
- Solutions commerciales : coûteuses, opaques, envoient les journaux vers des services externes
- Notre parti pris : outil **LOCAL**, **REPRODUCTIBLE** et **TRAÇABLE**, 100 % hors cloud externe

---

## Slide 4 — Problématique et objectifs

> **Comment détecter de manière fiable les activités suspectes (escalade IAM, réduction de journalisation) dans des journaux CloudTrail volumineux, EN LOCAL, avec des résultats traçables et réévaluables ?**

- Exigence 1 — Détection multi-signal : règles explicites (interprétables) + modèles ML (comportements inhabituels)
- Exigence 2 — Évaluation rigoureuse : baseline honnête, jeu de test **SÉPARÉ** de l'entraînement, métriques publiées
- Exigence 3 — Exploitabilité : interface d'investigation, traçabilité des décisions, aucune donnée envoyée à l'extérieur
- Objectifs : import idempotent · 15 règles + 5 séquences · scores IF/RF en observation · recette automatisée

---

## Slide 5 — Solution proposée

- Ingestion : lecture bornée (ijson), récépissés, provenance, gzip/JSON/JSONL, lot public ou fichier
- Pseudonymisation : HMAC-SHA256 local (privacy.key) sur ARN, compte, IP, politiques
- Moteur de règles : **15 règles IAM + 5 séquences corrélées** (même identité, fenêtre temporelle), MITRE ATT&CK
- Baseline de volume : > 34 événements / fenêtre 15 min par acteur (méthode simple exigée par le mandat)
- Isolation Forest (non supervisé) : 128 arbres, seuil calibré quantile 99 % (0,6532) sur fenêtres bénignes
- Random Forest (supervisé) : 96 arbres, encodage binaire, 4 216 événements (541 positifs S3)
- Combinaison : OR des signaux pour le marquage + classement continu par score normalisé
- Décision : **règles = alertes opérationnelles · modèles = MODE OBSERVATION**

---

## Slide 6 — Données et protocole d'évaluation

| Source | Période 2026 | Lignes | Positifs | Usage |
|---|---|---:|---:|---|
| ArielCyber — base_a.zip | 18–20 fév. | 16 495 | 0 | Calibration IF |
| ArielCyber — train_labeled | 27–28 avr. | 4 216 | 541 (S3) | Entraînement RF |
| ArielCyber — TestOn | 17 fév.–4 avr. | 24 087 | 2 585 | Évaluation finale |
| ryan91021 — dataset.csv | 7 janv.–25 fév. | 26 550 | aucun | Étude horaire |

- Licence : corpus publics (usage recherche, citation des auteurs) · code MIT · aucun scan de cible tierce
- Partition : aucun eventID commun entre lots · aucune clé d'acteur commune TestOn ↔ entraînement
- Anti-leakage : étiquettes hors vecteurs (pas de scénario, acteur, eventID, nom de fichier) · protocole **FIGÉ** avant calcul
- Scripts : `mission/probes/public_data.py` · `backend/study.py train|evaluate` · `qa/slices.py`

---

## Slide 7 — Architecture

*(Figure : rapport/figures/architecture.png)*

Monolithe modulaire : Interface React ↔ API FastAPI ↔ Services d'analyse (ingestion, pseudonymisation, détection, ML) ↔ Base PostgreSQL/SQLite · Worker optionnel (lecture AWS désactivée)

---

## Slide 8 — Technologies et dépôt Git

| Couche | Technologies |
|---|---|
| Backend | Python 3.12 · FastAPI · SQLAlchemy · Alembic · ijson · scikit-learn 1.9.1 · numpy |
| Frontend | React 18 · TypeScript · Vite · Tailwind · Recharts · React Router |
| Données | PostgreSQL 16 (prod/test) · SQLite (lanceur portable) · migrations Alembic |
| Tests | pytest (155 tests, couv. 87 %) · Vitest (18) · Playwright/Chrome · Docker Compose |
| Sécurité | Argon2 · sessions · CSP · HMAC-SHA256 · uploads durcis · AWS désactivé (lab) |

- Dépôt GitHub versionné : code, README d'installation, scripts, dépendances verrouillées, jeux de tests
- Vérification indépendante : `python3.12 qa/verify.py` (+ `--self-test` : 6 altérations rejetées)

---

## Slide 9 — Réalisation et configuration

```bash
git clone https://github.com/HamzaYazidi27/cloudtrail-sentinel.git
cd cloudtrail-sentinel
make doctor        # vérifie Python 3.12, Node, npm, outils PostgreSQL
make setup         # dépendances Python + build React
make admin         # migrations + compte administrateur initial
make up            # serveur sur 127.0.0.1:8765
```

- Lanceur portable `Demarrer.command` : aucun compte cloud ni jeton requis
- Commandes : `make train / evaluate / replay-public / analyze` · `make test / lint / audit / verify`
- Docker : Compose (PostgreSQL 16 + API + worker), `no-new-privileges`, `AWS_ENABLED=false`
- Traçabilité : journal d'audit (`audit_logs`) + notes d'analyste horodatées + `X-Request-ID`
- Rôles : admin / analyst / reader · environnements lab / live strictement séparés

---

## Slide 10 — Interface d'investigation

9 vues : **Dashboard** · **Événements** · **Alertes** (investigation, notes) · **Détail d'alerte** (preuves, facteurs) · **IAM** · **Règles** · **Sources** · **Modèles** · **Réglages**

*(Figures : evidence/recette/tableau.png · evidence/recette/modeles.png)*

---

## Slide 11 — Résultats : évaluation sur jeu de test séparé

*TestOn · 504 fenêtres 15 min · 12 positives · prévalence 2,38 %*

| Détecteur | VP | FP | Précision | Rappel | F1 | AP |
|---|---:|---:|---:|---:|---:|---:|
| Règles | 1 | 18 | 5,3 % | 8,3 % | 0,065 | 0,105 |
| Volume (baseline) | 7 | 51 | 12,1 % | 58,3 % | 0,200 | 0,396 |
| Isolation Forest | 8 | 53 | 13,1 % | 66,7 % | 0,219 | 0,267 |
| Random Forest | 8 | 42 | 16,0 % | 66,7 % | 0,258 | 0,130 |
| Combinaison | 12 | 75 | 13,8 % | 100 % | 0,242 | 0,096 |

- Périmètre Management (474 fenêtres) : **RF domine — précision 50 %, rappel 85,7 %, F1 0,632**
- Aucune approche n'est exploitable seule en automatique en global (meilleure précision : 16 %)

---

## Slide 12 — Courbes précision–rappel

*(Figure : rapport/figures/courbes-evaluation.png)*

Tous les services · périmètre Management — cinq détecteurs comparés sur le même jeu de test.

---

## Slide 13 — Analyse des erreurs

| Service | Uniques | Positifs | VP RF | FP RF | VP règles |
|---|---:|---:|---:|---:|---:|
| IAM | 967 | 6 | 0 | 0 | 2 |
| STS | 474 | 2 | 0 | 0 | 0 |
| S3 | 8 866 | 2 577 | 653 | 1 201 | 0 |
| Ensemble | 24 079 | 2 585 | 653 | 1 201 | 2 |

- La RF **MANQUE** les 6 positifs IAM et 2 STS — biais structurel : les 541 positifs d'entraînement sont tous S3
- Labels ≠ règles de conformité : un « faux positif » = désaccord avec les étiquettes du corpus
- 42 fenêtres écartées pour identité ambiguë (36 positifs) — l'attribution d'identité conditionne la mesure
- Faux positifs de la combinaison : 25 S3 · 18 IAM · 17 DynamoDB · 14 Lambda · 1 KMS

---

## Slide 14 — Tests et recette

| Niveau | Outil | Résultat |
|---|---|---|
| Unitaires backend | pytest + coverage | 155 tests · 0 échec · 87 % de couverture |
| Unitaires frontend | Vitest + Testing Library | 18 tests · 0 échec |
| Intégration | Playwright + PostgreSQL 16 | Imports simultanés, restauration, export : PASS |
| Conteneurs | Docker Compose | Build + API + rejeu : PASS |
| Preuves | `qa/verify.py --self-test` | 6 altérations de preuves rejetées |
| Dépendances | pip-audit · npm audit | 0 vulnérabilité signalée |

- Régression corrigée : HTTP 500 (collision `iam_identities.arn`) → HTTP 200, 6 alertes, rejeu idempotent (0 ajout)
- Performance : 4 216 événements en 2,3 s · ~2 000 entrées/s · p95 des lectures API ≈ 20,6 ms

---

## Slide 15 — Limitations et perspectives

- Modèles en **OBSERVATION** uniquement — aucune décision automatique sur les scores ; pas de probabilités de compromission
- Pas de validation métier : corpus contrôlé (scénarios de laboratoire) ≠ vérité terrain d'exploitation
- Collecte AWS non réalisée (mandat requis) — aucune écriture AWS effectuée
- Dérive temporelle forte : résultats février vs avril très différents → surveillance de dérive à prévoir
- Perspectives : étiquettes IAM/STS pour la RF · calibration des scores · délai de détection réel · intégrité des journaux
- Principe assumé : **un résultat modeste mais rigoureux vaut mieux qu'un score élevé avec du data leakage**

---

## Slide 16 — Conclusion

- Solution complète : analyse locale de journaux CloudTrail, détection IAM multi-signal, interface d'investigation, traçabilité intégrale
- Évaluation honnête : baseline vs IF/RF/combinaison sur jeu de test **SÉPARÉ**, protocole figé, échecs documentés (IAM/STS)
- Décision d'exploitation claire : **RÈGLES = alertes · MODÈLES = observation** avec prédictions consultables
- Qualité logicielle : 155+18 tests, recette PostgreSQL/Docker/Playwright, preuves vérifiables (`qa/verify.py`)
- Cadrage respecté : données publiques uniquement, analyse 100 % locale, aucun gros modèle, aucun service de langage
- Apports pédagogiques : protocole anti-leakage, baseline honnête, séparation stricte entraînement/test, traçabilité

---

## Slide 17 — Démonstration (7 minutes)

*Sur une entrée nouvelle non vue à l'entraînement :*

1. Démarrage : `bash ./Demarrer.command` → 127.0.0.1:8765 (authentification admin)
2. Sources de données → « Analyser le lot public » : 4 216 événements, 6 alertes (2,3 s)
3. Alertes → ouvrir l'alerte IAM-002 (`CreatePolicy`, event `e374de02…`) : preuves, facteurs de risque, RF 0,0469 hors S3, IF 0,6432
4. Investigation : note d'analyste sans donnée sensible → statut « en investigation » → persistance après redémarrage
5. **Entrée NOUVELLE hors entraînement** : import du lot TestOn (scénario non vu) → détection de séquence IAM-014/015 (blindage journalisation + escalade)
6. Modèles et évaluations : version `356f0e0c…`, courbes PR, détail d'une prédiction, export JSON filtré
7. Déconnexion + relance : données et notes retrouvées · aucun journal n'est envoyé à l'extérieur

---

## Slide 18 — Références et questions

- Corpus : ArielCyber Cloud Log Sampling · ryan91021/cloudtrail-anomaly-detection
- AWS CloudTrail User Guide · API LookupEvents
- scikit-learn : Isolation Forest · Random Forest · Average Precision · Common pitfalls
- MITRE ATT&CK Enterprise Matrix · SigmaHQ CloudTrail rules · Elastic detection rules
- Dépôt : github.com/HamzaYazidi27/cloudtrail-sentinel · Rapport : `rapport/Rapport-final.docx` · Preuves : `evidence/recette/`

**Merci de votre attention — Questions ?**
