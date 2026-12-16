# RAPPORT DE PROJET DE FIN D'ÉTUDES

**Intelligence Artificielle pour la Cybersécurité — Contrôle continu**

**Sujet :**
CloudTrail Sentinel — Analyse locale des journaux AWS CloudTrail, détection par règles IAM et évaluation de modèles d'apprentissage automatique

**Réalisé par :**
Hamza Yazidi
Ayoub Ouijili

**Tuteurs :**
Encadrant pédagogique : [Nom Prénom]

**Soutenu le :**
Semaine du 21 / 12 / 2026

**Dépôt Git :**
https://github.com/HamzaYazidi27/cloudtrail-sentinel

**Année universitaire :**
2026 / 2027

---

## Dédicace

Je dédie ce projet à mes parents, pour leur soutien indéfectible et leur confiance tout au long de mon parcours à l'EMSI. À mes frères et sœurs, pour leur encouragement dans les moments de doute. À mes coéquipiers et amis, pour les discussions, les nuits de travail partagées et la solidarité qui ont rendu ce projet possible. Enfin, à tous ceux qui, de près ou de loin, ont contribué à ma formation d'ingénieur.

**Hamza Yazidi · Ayoub Ouijili**

---

## Remerciements

Nous tenons à exprimer notre profonde gratitude à notre encadrant pédagogique, [Nom Prénom], pour sa disponibilité, ses conseils techniques précieux et sa patience tout au long de ce projet. Ses retours constructifs et sa rigueur scientifique ont été déterminants dans la qualité de ce travail.

Nous remercions l'ensemble des professeurs et intervenants de l'EMSI pour leurs enseignements en intelligence artificielle, en cybersécurité et en génie logiciel, qui ont rendu ce projet possible.

Nous remercions également les auteurs des corpus publics utilisés (Ariel Cyber Innovation Center et ryan91021) pour la mise à disposition de leurs jeux de données de recherche, ainsi que la communauté scikit-learn pour la qualité de ses outils.

Enfin, nous remercions nos familles et nos proches pour leur soutien indéfectible, leur patience et leurs encouragements durant cette période intense de travail.

---

## Résumé

Ce rapport présente la conception, le développement et l'évaluation de **CloudTrail Sentinel**, une application web locale dédiée à la détection d'activités suspectes dans les journaux AWS CloudTrail. Face à un volume massif d'événements cloud et à une faible visibilité des opérations IAM, la solution combine un moteur de règles de détection (15 règles et 5 séquences corrélées, cartographiées MITRE ATT&CK), une référence simple de volume, un Isolation Forest non supervisé et un Random Forest supervisé, le tout évalués rigoureusement sur un jeu de test public séparé de l'entraînement. L'application, bâtie sur FastAPI, React et PostgreSQL/SQLite, assure l'import de journaux, la pseudonymisation des identités, la corrélation par acteur, la traçabilité des décisions (journal d'audit) et une interface d'investigation complète. L'évaluation sur 504 fenêtres de 15 minutes (12 positives, prévalence 2,38 %) montre que le Random Forest atteint le meilleur F1 (0,258 ; 0,632 en périmètre Management) alors que la combinaison de signaux couvre 100 % des positifs au prix de 75 faux positifs. La décision retenue maintient les modèles en mode observation et les règles comme origine des alertes opérationnelles. 155 tests Python (couverture 87 %), 18 tests d'interface et une recette automatisée PostgreSQL/Docker/Playwright valident la livraison.

**Mots-clés :** AWS CloudTrail · détection d'intrusion · règles IAM · Isolation Forest · Random Forest · MITRE ATT&CK · pseudonymisation · SOC local

---

## Abstract

This report presents the design, development, and evaluation of **CloudTrail Sentinel**, a local web application for detecting suspicious activity in AWS CloudTrail logs. Facing a massive volume of cloud events and limited visibility of IAM operations, the solution combines an IAM detection rule engine (15 rules and 5 correlated sequences, mapped to MITRE ATT&CK), a simple volume baseline, an unsupervised Isolation Forest, and a supervised Random Forest, all rigorously evaluated on a separate public test set. Built on FastAPI, React, and PostgreSQL/SQLite, the application provides log ingestion, identity pseudonymisation, actor-based correlation, decision traceability (audit log), and a full investigation interface. Evaluation over 504 quarter-hour windows (12 positive, 2.38% prevalence) shows the Random Forest achieves the best F1 (0.258; 0.632 on Management events), while the signal combination reaches 100% recall at the cost of 75 false positives. The retained decision keeps models in observation mode and rules as the operational alert source. 155 Python tests (87% coverage), 18 UI tests, and an automated PostgreSQL/Docker/Playwright acceptance run validate the delivery.

**Keywords:** AWS CloudTrail · intrusion detection · IAM rules · Isolation Forest · Random Forest · MITRE ATT&CK · pseudonymisation · local SOC

---

## Liste des abréviations

| Abréviation | Signification |
|---|---|
| API | Application Programming Interface |
| AP | Average Precision |
| AWS | Amazon Web Services |
| CSP | Content Security Policy |
| CSV | Comma-Separated Values |
| FN / FP | Faux négatif / Faux positif |
| IAM | Identity and Access Management |
| IF | Isolation Forest |
| JSON | JavaScript Object Notation |
| MITRE | MITRE ATT&CK (cadre de tactiques et techniques) |
| MFA | Multi-Factor Authentication |
| RF | Random Forest |
| S3 | Amazon Simple Storage Service |
| SOC | Security Operations Center |
| SQL / SGBD | Structured Query Language / Système de Gestion de Base de Données |
| STS | Security Token Service |
| TP / VN | Vrai positif / Vrai négatif |
| UML | Unified Modeling Language |

---

## Liste des figures

| Figure | Description | Page |
|---|---|---|
| Figure 1 : Logo EMSI | École Marocaine des Sciences de l'Ingénieur | 1 |
| Figure 2 : Diagramme de Gantt | Planning du projet | 13 |
| Figure 3 : Diagramme de cas d'utilisation | Acteurs et fonctionnalités | 17 |
| Figure 4 : Diagramme de classes | Entités du modèle de données | 19 |
| Figure 5 : Diagramme de séquence | Flux d'import et d'analyse | 21 |
| Figure 6 : Diagramme d'activité | Pipeline de détection | 22 |
| Figure 7 : Architecture de l'application | Couches React / FastAPI / services / base | 25 |
| Figure 8 : Courbes précision–rappel | Cinq détecteurs sur le jeu de test | 33 |
| Annexe A | Captures : tableau de bord, modèles | 41 |
| Annexe B | Comparaison des métriques | 42 |

## Liste des tableaux

| Tableau | Description | Page |
|---|---|---|
| Tableau 1 : Contributions de l'équipe | Répartition du travail du binôme | 10 |
| Tableau 2 : Besoins fonctionnels | Fonctionnalités attendues | 15 |
| Tableau 3 : Besoins non fonctionnels | Contraintes qualité | 16 |
| Tableau 4 : Sources de données | Corpus, périodes, partitions train/test | 27 |
| Tableau 5 : Composants de la détection | Règles, baseline, IF, RF, combinaison | 32 |
| Tableau 6 : Évaluation — tous les services | Matrices de confusion et métriques | 33 |
| Tableau 7 : Évaluation — Management | Matrices de confusion et métriques | 34 |
| Tableau 8 : Analyse des erreurs | VP/FP RF et règles par service | 35 |
| Tableau 9 : Tests, validation, performance | Niveaux de test et résultats | 36 |
| Annexe C : Performance | Débit, latence, mémoire | 43 |

## Table des matières

- **Dédicace** ............................................................................................ III
- **Remerciements** ................................................................................... IV
- **Résumé** .............................................................................................. V
- **Abstract** ............................................................................................. VI
- **Liste des abréviations** ....................................................................... VII
- **Liste des figures** .............................................................................. VIII
- **Liste des tableaux** ............................................................................ IX
- **Table des matières** ............................................................................ X
- **Introduction générale** ........................................................................ 1
- **Chapitre 1 : Contexte général du projet** ........................................ 3
  - 1.1 Introduction .................................................................................. 3
  - 1.2 Présentation du projet .................................................................. 3
  - 1.3 Problématique .............................................................................. 5
  - 1.4 Cadre du projet ............................................................................. 6
  - 1.5 Missions et tâches .......................................................................... 7
  - 1.6 Conclusion .................................................................................... 8
- **Chapitre 2 : Conduite et gestion de projet** .................................... 9
  - 2.1 Introduction .................................................................................. 9
  - 2.2 Structure et organisation de l'équipe projet .................................. 9
  - 2.3 Méthodologies de gestion de projet utilisées .............................. 11
  - 2.4 Outils de collaboration .................................................................. 12
  - 2.5 Diagramme de Gantt ..................................................................... 13
  - 2.6 Conclusion .................................................................................. 14
- **Chapitre 3 : Analyse et conception** ................................................ 15
  - 3.1 Introduction ................................................................................ 15
  - 3.2 Besoins fonctionnels .................................................................... 15
  - 3.3 Besoins non fonctionnels ............................................................ 16
  - 3.4 Modélisation avec les diagrammes UML ...................................... 17
  - 3.5 Conclusion .................................................................................. 23
- **Chapitre 4 : Architecture technique** ................................................ 24
  - 4.1 Architecture de l'application ........................................................ 24
  - 4.2 Langages et technologies utilisées ............................................ 26
  - 4.3 Plateforme et outils de développement ....................................... 28
  - 4.4 Mise en œuvre ............................................................................. 29
  - 4.5 Conclusion .................................................................................. 38
- **Conclusion générale et perspectives** ................................................ 39
- **Annexe** ............................................................................................ 41
- **Référence** ........................................................................................ 42

---

## Introduction générale

L'adoption massive des infrastructures cloud a déplacé le périmètre de sécurité des organisations vers des systèmes multi-comptes et fortement dynamiques. AWS CloudTrail, journal de contrôle natif, trace chaque appel d'API et constitue une source privilégiée pour la détection d'intrusion. Cependant, le volume important d'événements légitimes et la rareté des signaux d'escalade de privilèges rendent leur exploitation difficile ; les solutions commerciales sont souvent coûteuses, opaques et envoient les journaux vers des services externes.

Ce projet, réalisé dans le cadre du module *Intelligence Artificielle pour la Cybersécurité* de l'EMSI, répond à un besoin réel : disposer d'un outil **local, reproductible et traçable** combinant des règles IAM explicites et des modèles d'apprentissage automatique, évalués rigoureusement sur un jeu de test séparé de l'entraînement.

Le rapport est organisé en quatre chapitres : contexte et problématique, conduite du projet, analyse et conception, architecture et mise en œuvre avec les résultats d'évaluation.

## Chapitre 1 : Contexte général du projet

### 1.1 Introduction

Un attaquant ayant obtenu un accès initial cherche à **élargir ses privilèges** (escalade IAM), **créer des backdoors** (clés, rôles de confiance), **désactiver la surveillance** (StopLogging) puis **pérenniser son accès** — tactiques *Privilege Escalation*, *Persistence*, *Defense Evasion* (MITRE ATT&CK). Les outils existants souffrent de faux positifs saturant les SOC, d'évaluations ML contaminées par l'entraînement, et d'un transfert de journaux vers des services externes.

### 1.2 Présentation du projet

#### 1.2.1 L'École Marocaine des Sciences de l'Ingénieur (EMSI)

L'EMSI forme des ingénieurs d'application en informatique et réseaux. Le projet est réalisé dans le cadre du module *Intelligence Artificielle pour la Cybersécurité*.

#### 1.2.2 CloudTrail Sentinel

Application web locale d'analyse de journaux CloudTrail : import (JSON, JSONL, gzip), normalisation, pseudonymisation, moteur de règles IAM et scores de deux modèles locaux. Interface d'investigation : événements, alertes, identités, règles, modèles, annotation et suivi des statuts.

#### 1.2.3 Périmètre et environnement

Le projet est livré en mode **laboratoire avec authentification** : la collecte AWS est désactivée (`AWS_ENABLED=false`), aucun appel n'est effectué vers le cloud, et seules des données publiques de recherche et des scénarios fictifs sont utilisés — aucun scan ni test sur cible tierce.

### 1.3 Problématique

Comment détecter de manière fiable les activités suspectes — escalade IAM et réduction de journalisation — dans des journaux CloudTrail volumineux, **en local**, avec des résultats **traçables et réévaluables** ? Trois exigences en découlent : une **détection multi-signal** (règles explicites + modèles ML), une **évaluation rigoureuse** (baseline honnête, jeu de test séparé, métriques publiées) et une **exploitabilité opérationnelle** (interface d'investigation, traçabilité des décisions, aucun service cloud externe).

### 1.4 Cadre du projet

#### 1.4.1 Présentation du projet

Le projet porte sur la version **CloudTrail Sentinel 2.0.0**, livrée avec authentification. Le dépôt Git contient l'intégralité des livrables : code source, README d'installation, scripts, dépendances verrouillées, jeux de tests et données d'exemple synthétiques.

#### 1.4.2 Objectifs généraux et spécifiques du projet

Importer et normaliser des journaux (4 216 événements, rejeu idempotent) ; détecter les configurations et séquences IAM suspectes (15 règles + 5 séquences) ; calculer des scores de modèles sur fenêtres d'acteur (IF et RF en observation) ; évaluer les approches (baseline vs ML sur jeu de test séparé) ; fournir une interface d'investigation ; garantir traçabilité et reproductibilité (`qa/verify.py`).

### 1.5 Missions et tâches

Les tâches couvrent : étude préalable et données ; conception du schéma ; moteur de détection (YAML, séquences) ; ingestion (lecture bornée, pseudonymisation HMAC-SHA256) ; entraînement des forêts (graine 1301) ; interface React ; tests et documentation.

### 1.6 Conclusion

Le contexte cloud rend la détection d'activités IAM suspectes critique et les approches existantes insatisfaisantes sur les plans du coût, de l'opacité et de la confidentialité. La problématique et les objectifs définis encadrent une solution locale, multi-signal, évaluée avec rigueur et traçable de bout en bout. Le chapitre suivant décrit la conduite et la gestion du projet au sein du binôme.

---

## Chapitre 2 : Conduite et gestion de projet

### 2.1 Introduction

Ce chapitre présente la structure de l'équipe, la méthodologie adoptée, les outils de collaboration et le planning du projet CloudTrail Sentinel.

### 2.2 Structure et organisation de l'équipe projet

Le projet est réalisé par un binôme d'étudiants de l'EMSI, chacun endossant un ensemble de tâches complémentaires couvrant toute la chaîne de développement.

**Tableau 1 — Contributions de l'équipe**

| Membre | Contributions principales |
|---|---|
| **Hamza Yazidi** | Étude préallable et documentation des données ; Moteur de détection (règles YAML, séquences, corrélation) ; Entraînement et évaluation des modèles (IF, RF) ; Rédaction du rapport. |
| **Ayoub Ouijili** | Architecture backend (API FastAPI, ingestion, pseudonymisation, migrations) ; Interface React (9 vues, investigation, exports) ; Tests et recette (pytest, Vitest, Playwright, Docker) ; Documentation. |

### 2.3 Méthodologies de gestion de projet utilisées

Approche **itérative et incrémentale** : chaque fonctionnalité est développée, testée puis intégrée avant la suivante, garantissant une version exécutable permanente. Livraisons versionnées via Git et tests automatisés exécutés à chaque livraison.

### 2.4 Outils de collaboration

- **Git / GitHub** : contrôle de version, historique complet, dépôt distant.
- **Make** : automatisation des commandes (installation, build, tests, entraînement, évaluation).
- **Docker / Docker Compose** : conteneurisation pour la reproductibilité.
- **pytest / Vitest / Playwright** : suites de tests (backend, interface, navigateur).

### 2.5 Diagramme de Gantt

![Gantt](rapport/figures/gantt.png)

**Figure 2 : Diagramme de Gantt — Planning du projet CloudTrail Sentinel**

### 2.6 Conclusion

L'organisation du binôme, la méthodologie itérative et les outils de collaboration (Git, Make, Docker, suites de tests) ont permis de conduire le projet de manière structurée, avec une version exécutable permanente et des livraisons versionnées. Le chapitre suivant présente l'analyse et la conception du système.

---

## Chapitre 3 : Analyse et conception

### 3.1 Introduction

Ce chapitre présente les besoins fonctionnels et non fonctionnels du projet, puis la modélisation du système avec les diagrammes UML.

### 3.2 Besoins fonctionnels

**Tableau 2 — Besoins fonctionnels**

| # | Besoin | Description |
|---|---|---|
| BF1 | Import de journaux | Fichiers CloudTrail (JSON, JSONL, gzip) ou lot public, récépissé et provenance |
| BF2 | Analyse | Normalisation, pseudonymisation, détection par règles, calcul des scores ML |
| BF3 | Consultation des événements | Pagination, filtres, tri, export JSON, détail |
| BF4 | Gestion des alertes | Filtres, détail (preuves, facteurs), statuts, notes d'analyste |
| BF5 | Vue IAM | Identités et groupes de corrélation |
| BF6 | Gestion des règles | Consultation, activation/désactivation |
| BF7 | Modèles et évaluations | Versions, métriques, détails de prédiction |
| BF8 | Administration | Comptes, réglages, journal d'audit (admin uniquement) |

### 3.3 Besoins non fonctionnels

**Tableau 3 — Besoins non fonctionnels**

| # | Besoin | Description |
|---|---|---|
| BNF1 | Sécurité | Authentification, 3 rôles, Argon2, en-têtes CSP |
| BNF2 | Confidentialité | Pseudonymisation HMAC-SHA256, aucune donnée sortante |
| BNF3 | Performance | 4 216 événements en < 3 s ; lectures API < 25 ms |
| BNF4 | Traçabilité | Journal d'audit, notes horodatées avec auteur |
| BNF5 | Reproductibilité | Dépendances verrouillées, graine fixe, manifeste vérifiable |
| BNF6 | Portabilité | macOS/Linux ou Docker, sans compte cloud |

### 3.4 Modélisation avec les diagrammes UML

#### 3.4.1 Diagramme de cas d'utilisation

Le diagramme identifie les acteurs (Analyste, Administrateur) et les fonctionnalités principales du système.

![Cas d'utilisation](rapport/figures/uml-cas-utilisation.png)

**Figure 3 : Diagramme de cas d'utilisation**

#### 3.4.2 Diagramme de classe

Le diagramme de classes modélise les entités principales : événements CloudTrail, alertes, règles, identités IAM, prédictions et opérateurs.

![Classes](rapport/figures/uml-classes.png)

**Figure 4 : Diagramme de classes**

#### 3.4.3 Diagramme de séquence

Le diagramme illustre le flux principal : connexion, import (lecture bornée + pseudonymisation), analyse (règles + scores IF/RF), persistance des alertes et prédictions.

![Séquence](rapport/figures/uml-sequence.png)

**Figure 5 : Diagramme de séquence**

#### 3.4.4 Diagramme d'activité

Le diagramme décrit le pipeline de détection : de l'import jusqu'à la création d'une alerte ou à la persistance d'une prédiction en observation.

![Activité](rapport/figures/uml-activite.png)

**Figure 6 : Diagramme d'activité**

### 3.5 Conclusion

L'analyse et la conception ont permis de clarifier les besoins fonctionnels et non fonctionnels du système et de modéliser ses principales entités et interactions à l'aide des diagrammes UML. Le chapitre suivant présente l'architecture technique et la mise en œuvre du projet.

---

## Chapitre 4 : Architecture technique

### 4.1 Architecture de l'application

Architecture **monolithique modulaire** : FastAPI sert l'API REST et l'interface React compilée, PostgreSQL (ou SQLite) assure la persistance, un worker optionnel traite les files. Couches séparées : routes REST, services (ingestion, détection, ML), domaine (SQLAlchemy), présentation (React).

![Architecture](rapport/figures/architecture.png)

**Figure 7 : Architecture de l'application**

### 4.2 Langages et technologies utilisées

#### 4.2.1 Développement du back end avec Python et FastAPI

Python 3.12 avec FastAPI (contrats OpenAPI, validation Pydantic), SQLAlchemy 2.0 et Alembic pour la persistance, ijson pour la lecture incrémentale, boto3 pour la collecte AWS optionnelle (désactivée), scikit-learn 1.9.1 pour les modèles.

#### 4.2.2 Développement du front end avec React

React 18 + TypeScript, compilation Vite, style Tailwind CSS, graphiques Recharts, navigation React Router, icônes Lucide React ; tests Vitest + Testing Library.

#### 4.2.3 Base de données

PostgreSQL 16 (test/production conteneurisée) et SQLite (lanceur portable). Le schéma comprend dix tables : événements, alertes, règles, identités, groupes de corrélation, réglages, audit, jobs d'import, prédictions et opérateurs. Migrations Alembic.

#### 4.2.4 Communication et sécurité

Appels REST JSON ; authentification obligatoire (sessions), 3 rôles, hachage Argon2, pseudonymisation HMAC-SHA256, en-têtes CSP/X-Frame-Options/nosniff, uploads durcis (80 Mo max), séparation stricte espaces lab/live.

#### 4.2.5 Outils de collaboration

Git/GitHub, Make, Docker, Ruff, pip-audit, pytest/Vitest/Playwright.

### 4.3 Plateforme et outils de développement

macOS (Apple Silicon), Python 3.12, Node.js 24+, Visual Studio Code ; API testée via Swagger (`/api/docs`) ; recette Chrome (Playwright) + PostgreSQL 16.

### 4.4 Mise en œuvre

#### 4.4.1 Données et protocole d'évaluation

Les données sont exclusivement **publiques** et de **scénarios fictifs** ; aucune donnée privée ni scan de cible tierce.

**Tableau 4 — Sources de données**

| Source | Période UTC 2026 | Lignes | Positifs | Usage |
|---|---|---:|---:|---|
| ArielCyber — `base_a.zip` | 18–20 fév. | 16 495 | 0 | Calibration IF |
| ArielCyber — `train_labeled_a.zip` | 27–28 avr. | 4 216 | 541 (S3) | Entraînement RF |
| ArielCyber — `TestOn` | 17 fév.–4 avr. | 24 087 | 2 585 | Évaluation finale |
| ryan91021 — `dataset.csv` | 7 janv.–25 fév. | 26 550 | aucun | Étude horaire |

**Licence :** corpus publics (recherche, citation) ; code MIT. **Schéma :** champs CloudTrail (`eventID`, `eventTime`, `eventName`, `eventSource`, `awsRegion`, `userIdentity`, `requestParameters`, `errorCode`, `readOnly`, `managementEvent`, `eventCategory`) ; étiquettes `should_sample`/`attack_name` ; CSV sans identité ni étiquette. **Partition :** aucun `eventID` commun entre lots, étiquettes hors vecteurs, protocole figé avant calcul. **Scripts :** `mission/probes/public_data.py`, `backend/study.py`, `qa/slices.py`.

#### 4.4.2 Interface de connexion

Authentification obligatoire, trois rôles (administrateur, analyste, lecteur), compte admin créé au premier démarrage.

#### 4.4.3 Tableau de bord

Indicateurs clés (événements, alertes, identités), tendances temporelles, répartition par sévérité et par règle, dernières détections — **capture en Annexe A**.

#### 4.4.4 Consultation des événements

Pagination, recherche plein texte, filtres (risque, statut, source, région, scénario), tri, export JSON filtré, détail complet de chaque événement.

#### 4.4.5 Gestion des alertes et investigation

Liste filtrable (sévérité, règle, statut) ; détail avec preuves expurgées, facteurs de risque, historique de statuts ; notes d'analyste horodatées ; passage en investigation et clôture tracés au journal d'audit.

#### 4.4.6 Modèles et évaluations

Versions actives (empreinte SHA-256), métriques d'évaluation, détails des prédictions avec abstentions motivées — **capture en Annexe A**.

**Tableau 5 — Composants de la détection**

| Composant | Ajustement | Sortie |
|---|---|---|
| Règles | 15 règles + 5 séquences | Au moins une détection |
| Volume (baseline) | Fenêtre 15 min par acteur | > 34 événements |
| Isolation Forest | 128 arbres, seuil quantile 99 % (0,6532) | Score d'anomalie |
| Random Forest | 96 arbres, encodage binaire | Score ≥ 0,5 (S3) |
| Combinaison | OR des signaux | Marquage + classement |

#### 4.4.7 Résultats de l'évaluation et analyse des erreurs

Évaluation sur **TestOn** (24 087 événements, 2 585 positifs), séparé de l'entraînement. Sur 504 fenêtres éligibles (42 écartées pour identité ambiguë), 12 positives (prévalence 2,38 %) :

**Tableau 6 — Évaluation — tous les services**

| Détecteur | VP | FP | FN | VN | Précision | Rappel | F1 | AP | FP/1000 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Règles | 1 | 18 | 11 | 474 | 5,3 % | 8,3 % | 0,065 | 0,105 | 36,6 |
| Volume (baseline) | 7 | 51 | 5 | 441 | 12,1 % | 58,3 % | 0,200 | 0,396 | 103,7 |
| Isolation Forest | 8 | 53 | 4 | 439 | 13,1 % | 66,7 % | 0,219 | 0,267 | 107,7 |
| Random Forest | 8 | 42 | 4 | 450 | 16,0 % | 66,7 % | 0,258 | 0,130 | 85,4 |
| Combinaison | 12 | 75 | 0 | 417 | 13,8 % | 100 % | 0,242 | 0,096 | 152,4 |

![Courbes PR](rapport/figures/courbes-evaluation.png)

**Figure 8 : Courbes précision–rappel**

Sur le périmètre **Management** (474 fenêtres, 7 positives), la **Random Forest domine** : précision 50,0 %, rappel 85,7 %, **F1 0,632** (contre 0,077 pour les règles). Le volume d'alertes est de **29 fenêtres/journée présente** et le **délai médian de clôture théorique de 565,5 s**.

**Tableau 7 — Évaluation — périmètre Management**

| Détecteur | VP | FP | FN | VN | Précision | Rappel | F1 | AP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Règles | 1 | 18 | 6 | 449 | 5,3 % | 14,3 % | 0,077 | 0,156 |
| Volume | 2 | 31 | 5 | 436 | 6,1 % | 28,6 % | 0,100 | 0,037 |
| Isolation Forest | 1 | 20 | 6 | 447 | 4,8 % | 14,3 % | 0,071 | 0,061 |
| **Random Forest** | **6** | **6** | **1** | **461** | **50,0 %** | **85,7 %** | **0,632** | **0,470** |
| Combinaison | 6 | 42 | 1 | 425 | 12,5 % | 85,7 % | 0,218 | 0,201 |

**Tableau 8 — Analyse des erreurs par service (TestOn)**

| Service | Uniques | Positifs | VP RF | FP RF | VP règles | FP règles |
|---|---:|---:|---:|---:|---:|---:|
| IAM | 967 | 6 | 0 | 0 | 2 | 20 |
| STS | 474 | 2 | 0 | 0 | 0 | 0 |
| S3 | 8 866 | 2 577 | 653 | 1 201 | 0 | 0 |
| Ensemble | 24 079 | 2 585 | 653 | 1 201 | 2 | 20 |

La RF **manque les six positifs IAM et les deux STS** — biais structurel lié aux 541 positifs d'entraînement tous S3. Aucune approche n'est exploitable seule en automatique en global (meilleure précision : 16 %).

#### 4.4.8 Tests et recette

**Tableau 9 — Tests, validation et performance**

| Niveau | Outil | Résultat |
|---|---|---|
| Backend | pytest + coverage | 155 tests · 0 échec · 87 % |
| Frontend | Vitest + Testing Library | 18 tests · 0 échec |
| Intégration | Playwright + PostgreSQL 16 | PASS (imports, restauration, export) |
| Conteneurs | Docker Compose | PASS |
| Preuves | `qa/verify.py --self-test` | 6 altérations rejetées |
| Performance | Import 4 216 lignes | 2,3 s · ~2 000 entrées/s · p95 API 20,6 ms |

Une régression de référence a été corrigée : HTTP 500 (collision `iam_identities.arn`) → HTTP 200, 6 alertes, rejeu idempotent (0 ajout).

#### 4.4.9 Scénario de vérification en direct

Base neuve → import du lot public (4 216 événements, 2,3 s) → 6 alertes → rejeu idempotent → retrouver l'événement `e374de02…` (action `CreatePolicy`) dans la vue Modèles (RF 0,0469 hors S3, IF 0,6432) → alerte `ALT-D0B4DC88` en investigation avec note → persistance après redémarrage. Scores confrontés au calcul hors ligne (écart maximal 0).

### 4.5 Conclusion

Le quatrième chapitre a détaillé l'architecture technique de l'application : l'architecture monolithique modulaire, les technologies utilisées (Python/FastAPI, React, PostgreSQL), les outils de développement et la mise en œuvre complète, y compris les données, les interfaces, les résultats d'évaluation, les tests et le scénario de vérification. Le chapitre final conclut le projet.

---

## Conclusion générale et perspectives

Ce rapport a présenté le développement de **CloudTrail Sentinel**, application web locale de détection d'activités suspectes dans les journaux AWS CloudTrail, combinant un moteur de règles IAM explicite et des modèles d'apprentissage automatique évalués sur un jeu de test séparé de l'entraînement.

Les résultats montrent que le **Random Forest domine sur le périmètre Management** (F1 0,632, précision 50 %), que la **combinaison couvre 100 % des positifs** au prix de 75 faux positifs, et que l'analyse des erreurs documente l'échec de la RF sur IAM/STS (biais des données d'entraînement, positifs tous S3). La décision retenue : **les règles restent la source des alertes opérationnelles, les modèles sont maintenus en mode observation**.

L'application est entièrement testée (155 tests Python, 18 tests d'interface, recette PostgreSQL/Docker/Playwright), traçable (journal d'audit, notes d'analyste) et reproductible (`qa/verify.py`), avec pseudonymisation des identités et absence d'écriture AWS.

**Perspectives :** étiquettes IAM/STS pour la RF, calibration des scores, surveillance de dérive, intégrité des journaux CloudTrail, validation AWS en lecture seule. Ce projet a illustré qu'un résultat modeste mais rigoureux vaut mieux qu'un score élevé obtenu avec du data leakage.

## Annexe

**Annexe A — Écrans de l'application**

![Tableau de bord](../evidence/recette/tableau.png)

![Modèles](../evidence/recette/modeles.png)

**Annexe B — Comparaison des métriques**

![Métriques](rapport/figures/metrics-comparison.png)

**Annexe C — Tableau 10 : Mesures de performance détaillées**

| Lignes reçues | Secondes | Entrées/s | RSS en Mio |
|---:|---:|---:|---:|
| 500 | 0,3050 | 1 639 | 269,6 |
| 2 000 | 1,0077 | 1 985 | 282,4 |
| 13 895 | 6,4112 | 2 167 | 271,1 |

**Annexe D — Régénération des figures**

```bash
python qa/figures.py evidence/recette   # courbes PR
python rapport/build_rapport.py         # reconstruit le DOCX
```

## Référence

1. Ariel Cyber Innovation Center, *Cloud Log Sampling Dataset*, 2026 — https://github.com/ArielCyber/cloud_log_sampling
2. ryan91021, *cloudtrail-anomaly-detection* (export anonymisé) — https://github.com/ryan91021/cloudtrail-anomaly-detection
3. Amazon Web Services, *AWS CloudTrail User Guide* — https://docs.aws.amazon.com/awscloudtrail/latest/userguide/
4. Amazon Web Services, *API LookupEvents* — https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html
5. scikit-learn, *Isolation Forest* — https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html
6. scikit-learn, *Random Forest Classifier* — https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html
7. scikit-learn, *Average Precision* — https://scikit-learn.org/stable/modules/generated/sklearn.metrics.average_precision_score.html
8. scikit-learn, *Common pitfalls and anti-patterns* — https://scikit-learn.org/stable/common_pitfalls.html
9. MITRE ATT&CK, *Enterprise Matrix* — https://attack.mitre.org/matrices/enterprise/
10. SigmaHQ, *CloudTrail detection rules* — https://github.com/SigmaHQ/sigma/tree/master/rules/cloud/aws/cloudtrail
11. Elastic, *AWS detection rules* — https://github.com/elastic/detection-rules
12. OWASP, *Cheat Sheet Series* (Authorization, Logging, File Upload) — https://cheatsheetseries.owasp.org/
13. FastAPI — https://github.com/fastapi/fastapi · React — https://react.dev/ · PostgreSQL — https://www.postgresql.org/
