# RAPPORT DE PROJET DE CONTRÔLE CONTINU

**ÉCOLE MAROCAINE DES SCIENCES DE L'INGÉNIEUR (EMSI)** — *Logo : rapport/figures/logo-emsi.png*

**Intelligence Artificielle pour la Cybersécurité — Contrôle continu 2026/2027**

**Sujet :** CloudTrail Sentinel — Analyse locale des journaux AWS CloudTrail, détection par règles IAM et évaluation de modèles d'apprentissage automatique

**Réalisé par :**
- **Hamza Yazidi**
- **Ayoub Ouijili**

**Encadrant pédagogique :** [Nom Prénom]

**Soutenu le :** semaine du 21 décembre 2026

**Dépôt Git :** https://github.com/HamzaYazidi27/cloudtrail-sentinel

**Année universitaire :** 2026 / 2027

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

Ce rapport présente la conception, le développement et l'évaluation de **CloudTrail Sentinel**, une application web locale dédiée à la détection d'activités suspectes dans les journaux AWS CloudTrail. Face à un volume massif d'événements cloud et à une faible visibilité des opérations IAM, la solution combine un moteur de règles de détection (15 règles et 5 séquences corrélées, cartographiées MITRE ATT&CK), une référence simple de volume, un Isolation Forest non supervisé et un Random Forest supervisé, le tout évalués rigoureusement sur un jeu de test public séparé de l'entraînement. L'application, bâtie sur FastAPI, React et PostgreSQL/SQLite, assure l'import de journaux, la pseudonymisation des identités, la corrélation par acteur, la traçabilité des décisions (journal d'audit) et une interface d'investigation complète. L'évaluation sur 504 fenêtres de 15 minutes (12 positives, prévalence 2,38 %) montre que le Random Forest atteint le meilleur F1 (0,258, 0,500 en périmètre Management) alors que la combinaison de signaux couvre 100 % des positifs au prix de 75 faux positifs. La décision retenue maintient les modèles en mode observation et les règles comme origine des alertes opérationnelles. 155 tests Python (couverture 87 %), 18 tests d'interface et une recette automatisée PostgreSQL/Docker/Playwright valident la livraison.

**Mots-clés :** AWS CloudTrail · détection d'intrusion · règles IAM · Isolation Forest · Random Forest · MITRE ATT&CK · pseudonymisation · SOC local

---

## Abstract

This report presents the design, development, and evaluation of **CloudTrail Sentinel**, a local web application for detecting suspicious activity in AWS CloudTrail logs. Facing a massive volume of cloud events and limited visibility of IAM operations, the solution combines an IAM detection rule engine (15 rules and 5 correlated sequences, mapped to MITRE ATT&CK), a simple volume baseline, an unsupervised Isolation Forest, and a supervised Random Forest, all rigorously evaluated on a separate public test set. Built on FastAPI, React, and PostgreSQL/SQLite, the application provides log ingestion, identity pseudonymisation, actor-based correlation, decision traceability (audit log), and a full investigation interface. Evaluation over 504 quarter-hour windows (12 positive, 2.38% prevalence) shows the Random Forest achieves the best F1 (0.258; 0.500 on Management events), while the signal combination reaches 100% recall at the cost of 75 false positives. The retained decision keeps models in observation mode and rules as the operational alert source. 155 Python tests (87% coverage), 18 UI tests, and an automated PostgreSQL/Docker/Playwright acceptance run validate the delivery.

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
| Figure 1 | Architecture logique de CloudTrail Sentinel | 4 |
| Figure 2 | Courbes précision–rappel des cinq détecteurs | 8 |
| Figure 3 | Comparaison des métriques (tous services / Management) | 9 |
| Figure 4 | Tableau de bord de l'application | 10 |
| Figure 5 | Vue Modèles et évaluations | 11 |

---

## Liste des tableaux

| Tableau | Description | Page |
|---|---|---|
| Tableau 1 | Sources de données et partitions train/test | 5 |
| Tableau 2 | Composants de la solution de détection | 6 |
| Tableau 3 | Évaluation par fenêtre — tous les services | 8 |
| Tableau 4 | Évaluation par fenêtre — périmètre Management | 9 |
| Tableau 5 | Analyse des erreurs par service | 9 |
| Tableau 6 | Mesures de performance de l'application | 10 |
| Tableau 7 | Répartition des contributions du binôme | 12 |

---

## Table des matières

- **Dédicace** ............................................................................................ II
- **Remerciements** ................................................................................... III
- **Introduction générale** ........................................................................ 1
- **Chapitre 1 — Contexte général du projet** ........................................ 1
  - 1.1 Contexte : la sécurité des environnements cloud ................................ 1
  - 1.2 Problématique ................................................................................ 2
  - 1.3 Cadre du projet et objectifs ............................................................. 2
  - 1.4 Missions et tâches ........................................................................... 3
  - 1.5 Conclusion ..................................................................................... 3
- **Chapitre 2 — Solution proposée, données et détection** .................... 3
  - 2.1 Vue d'ensemble de la solution ........................................................... 3
  - 2.2 Données utilisées, licence et partitions ............................................ 4
  - 2.3 Moteur de règles et corrélation (baseline) ....................................... 5
  - 2.4 Approche ML : Isolation Forest, Random Forest, combinaison .......... 6
  - 2.5 Conclusion ..................................................................................... 7
- **Chapitre 3 — Architecture technique et réalisation** .......................... 7
  - 3.1 Architecture de l'application ............................................................ 7
  - 3.2 Langages et technologies ............................................................... 8
  - 3.3 Mise en œuvre : installation et configuration ................................ 8
  - 3.4 Interface, traçabilité et sécurité .................................................... 9
  - 3.5 Tests et validation ........................................................................ 10
  - 3.6 Conclusion .................................................................................... 11
- **Chapitre 4 — Évaluation, résultats et limites** .................................... 11
  - 4.1 Protocole d'évaluation et baseline ................................................. 11
  - 4.2 Résultats sur le jeu de test séparé ................................................. 12
  - 4.3 Analyse des erreurs et limites de généralisation ............................ 12
  - 4.4 Scénario de vérification en direct (base vide → prédiction) ............. 13
  - 4.5 Limitations du projet et perspectives ............................................. 13
  - 4.6 Conclusion .................................................................................... 14
- **Conclusion générale** ............................................................................ 14
- **Répartition des contributions du binôme** ............................................ 14
- **Référence** ............................................................................................ 15
- **Annexe A — Écran de l'application** .................................................... 16

---

## Introduction générale

L'adoption massive des infrastructures cloud a déplacé le périmètre de sécurité des organisations vers des systèmes multi-comptes, multi-régions et fortement dynamiques. AWS CloudTrail, journal de contrôle natif de la plateforme, produit une trace de chaque appel d'API, ce qui en fait une source privilégiée pour la détection d'intrusion. Cependant, l'exploitation de ces journaux se heurte à deux difficultés : le volume important d'événements quotidiens, majoritairement légitimes, et la rareté des signaux d'escalade de privilèges ou de persistance, souvent noyés dans le bruit. Les solutions commerciales existantes sont coûteuses, parfois opaques et envoient les journaux vers des services externes, ce qui pose des contraintes de confidentialité.

Ce projet s'inscrit dans le module *Intelligence Artificielle pour la Cybersécurité* et répond à un besoin réel : disposer d'un outil **local, reproductible et traçable** capable d'analyser des journaux CloudTrail, de détecter des mises en configuration et des séquences d'actions suspectes via des règles explicites, et de comparer honnêtement des approches d'apprentissage automatique — supervisée et non supervisée — à une baseline simple, sur un jeu de test rigoureusement séparé de l'entraînement.

Le présent rapport dresse le contexte et la problématique, décrit la solution retenue et les données mobilisées, présente l'architecture technique et les modalités de réalisation, puis expose les résultats d'évaluation, l'analyse des erreurs et les limites avant de conclure.

---

## Chapitre 1 — Contexte général du projet

### 1.1 Contexte : la sécurité des environnements cloud

Dans les environnements AWS, la sécurité repose sur le modèle de confiance partagée du fournisseur et sur la responsabilité de l'entreprise pour ses identités, ses permissions et ses données. Les comptes AWS gèrent des dizaines de milliers d'appels d'API par jour : création de politiques IAM, attribution de clés d'accès, ouverture de relations de confiance de rôles, modifications de trails CloudTrail, opérations de stockage S3, etc. Un attaquant ayant obtenu un accès initial cherche classiquement à **élargir ses privilèges** (escalade IAM), **créer des backdoors** (clés d'accès, rôles de confiance), **désactiver la surveillance** (StopLogging, DeleteTrail) puis **pérenniser son accès**. Ces motifs correspondent aux tactiques *Initial Access*, *Privilege Escalation*, *Persistence* et *Defense Evasion* du cadre MITRE ATT&CK.

Les outils de détection existants (IDS cloud, SIEM commerciaux) souffrent de trois défauts récurrents : (i) des règles génériques génèrent un volume de faux positifs qui sature les équipes SOC ; (ii) l'usage de modèles d'apprentissage automatique s'accompagne rarement d'une évaluation honnête — le jeu de test étant souvent contaminé par l'entraînement ; (iii) l'analyse des journaux hors de l'infrastructure de l'entreprise impose un transfert de données sensible.

### 1.2 Problématique

Comment détecter de manière fiable les activités suspectes — notamment d'escalade de privilèges et de réduction de journalisation — dans des journaux CloudTrail volumineux, **en local**, avec des résultats **traçables et réévaluables** ?

Trois exigences en découlent :
1. **Détection multi-signal** : combiner des règles explicites (interprétables, auditables) et des modèles d'apprentissage (capables de repérer des comportements inhabituels non couverts par les règles).
2. **Évaluation rigoureuse** : comparer les approches sur un jeu de test **séparé** de l'entraînement, avec une baseline honnête, et publier les métriques (précision, rappel, F1, Average Precision) plutôt que de sur-promettre.
3. **Exploitabilité opérationnelle** : fournir une interface d'investigation avec traçabilité des décisions (notes d'analyste, journal d'audit), sans dépendre de services cloud externes.

### 1.3 Cadre du projet et objectifs

Le projet porte sur la version **CloudTrail Sentinel 2.0.0**, application web de laboratoire livrée avec authentification, dont la collecte AWS réelle est **désactivée** (périmètre *lab*). Les objectifs retenus sont :

| # | Objectif | Critère d'acceptation |
|---|---|---|
| O1 | Importer et normaliser des journaux CloudTrail (JSON, JSONL, gzip) | 4 216 événements importés, rejeu idempotent (0 ajout) |
| O2 | Détecter les configurations et séquences IAM suspectes | 15 règles + 5 séquences, alertes créées et dédupliquées |
| O3 | Calculer des scores de modèles sur fenêtres d'acteur | Scores IF et RF persistés, mode observation |
| O4 | Évaluer rigoureusement les approches | Baseline vs ML sur jeu de test séparé, métriques publiées |
| O5 | Fournir une interface d'investigation complète | Dashboard, alertes, notes, export, persistance |
| O6 | Garantir la traçabilité et la reproductibilité | Journal d'audit, manifeste de recette, `qa/verify.py` |

### 1.4 Missions et tâches

Les tâches réalisées couvrent l'ensemble de la chaîne : étude préalable et répartition des données ; conception du schéma de base (entités événements, alertes, identités, corrélations, prédictions) ; implémentation du moteur de détection (matchers YAML, corrélation de séquences, facteurs de risque) ; implémentation de l'ingestion (lecture bornée ijson, récépissés, pseudonymisation HMAC-SHA256) ; entraînement et export des forêts (scikit-learn 1.9.1, graine 1301) ; développement de l'interface React ; mise en place des tests (pytest, Vitest, Playwright) et de la recette automatisée ; rédaction de la documentation d'installation et d'exploitation.

### 1.5 Conclusion

Le contexte cloud rend la détection d'activités IAM suspectes critique et les approches existantes insatisfaisantes sur les plans du coût, de l'opacité et de la confidentialité. La problématique et les objectifs définis encadrent une solution locale, multi-signal, évaluée avec rigueur et traçable de bout en bout. Le chapitre suivant décrit la solution et les données mobilisées.

---

## Chapitre 2 — Solution proposée, données et détection

### 2.1 Vue d'ensemble de la solution

CloudTrail Sentinel est une application web monolithique composée de trois couches : un **moteur d'ingestion et d'analyse** (FastAPI + SQLAlchemy), un **moteur de détection multi-signal** (règles, baseline de volume, IF, RF, combinaison) et une **interface d'investigation** (React). Le flux principal est le suivant :

1. **Ingestion** : lecture des journaux (fichier, lot public, API AWS optionnelle désactivée), normalisation des champs CloudTrail, création d'un récépissé (`ImportJob`) avec empreintes et provenance.
2. **Pseudonymisation** : les identités (ARN, compte, IP, politiques) sont hachées avec une clé locale (`privacy.key`, HMAC-SHA256), conservant uniquement les champs utiles à la détection.
3. **Détection** : le moteur de règles évalue les 15 règles IAM et les 5 séquences corrélées ; les scores ML sont calculés sur des **fenêtres de 15 minutes par acteur stable**.
4. **Investigation** : les alertes sont dédupliquées, enrichies de preuves et de facteurs de risque, puis suivies (nouveau, investigation, résolu) avec notes horodatées ; chaque action est journalisée dans `audit_logs`.

La figure 1 présente l'architecture logique.

![Architecture](rapport/figures/architecture.png)

**Figure 1 — Architecture logique de CloudTrail Sentinel**

### 2.2 Données utilisées, licence et partitions

Les données proviennent exclusivement de **jeux publics** et de **scénarios fictifs de laboratoire** ; aucune donnée privée ni scan de cible tierce n'a été utilisé.

**Sources (empreintes SHA-256 recalculées, voir `evidence/recette/corpus.json`) :**

| Source | Période UTC 2026 | Lignes | Positifs | Usage |
|---|---|---:|---:|---|
| [ArielCyber — `TrainOn/base_a.zip`](https://github.com/ArielCyber/cloud_log_sampling) | 18–20 fév. | 16 495 | 0 | Calibration de l'Isolation Forest (fénêtres bénignes) |
| [ArielCyber — `TrainOn/train_labeled_a.zip`](https://github.com/ArielCyber/cloud_log_sampling) | 27–28 avr. | 4 216 | 541 (tous S3) | Entraînement de la RF et régression de l'application |
| [ArielCyber — `TestOn/labeled_cloudtrail_a.zip`](https://github.com/ArielCyber/cloud_log_sampling) | 17 fév.–4 avr. | 24 087 | 2 585 | Évaluation finale séparée par scénarios |
| [ryan91021 — `dataset.csv`](https://github.com/ryan91021/cloudtrail-anomaly-detection) | 7 janv.–25 fév. | 26 550 | aucun (non étiqueté) | Étude indépendante par heure UTC |

**Licence et conditions d'utilisation :** le corpus ArielCyber est publiquement accessible et décrit comme provenant d'une infrastructure AWS contrôlée avec scénarios ; sa révision ne comporte pas de fichier de licence explicite à la racine — son usage est donc limité à la recherche académique, avec citation des auteurs, et vérification des droits exigée avant redistribution. Le CSV de ryan91021 est déclaré anonymisé par son auteur ; sa provenance ne peut pas être certifiée indépendamment. Le code de l'application est sous licence **MIT**. Les figures de ce rapport sont **régénérables** depuis les rapports JSON de la recette : `python qa/figures.py evidence/recette` puis `python rapport/build_rapport.py` (reconstruit le DOCX à partir de `Rapport-final.md`).

**Schéma des données :** les archives JSON contiennent des événements au format natif CloudTrail — champs clés : `eventID`, `eventTime`, `eventName`, `eventSource`, `awsRegion`, `userIdentity` (type, ARN, compte, contexte de session MFA), `requestParameters`, `responseElements`, `errorCode`, `readOnly`, `managementEvent`, `eventCategory` (*Management* / *Data*). Les archives étiquetées comportent en outre `should_sample` (positif/négatif) et `attack_name` (scénario). Le CSV comporte 9 colonnes dérivées : `awsregion`, `errorcode`, `eventname`, `eventsource`, `eventtime`, `managementevent`, `readonly`, `sourceipaddress`, `useragent` — sans identité, sans identifiant unique vérifiable et sans étiquette.

**Partitionnement train/test :** les trois lots JSON sont disjoints (aucun `eventID` commun) et aucune clé d'acteur stable n'est commune entre `TestOn` et les lots d'entraînement. Les étiquettes sont isolées dans un dictionnaire de vérité terrain inaccessible au chemin de prédiction ; aucun scénario, identifiant d'acteur, `eventID` ni nom de fichier n'entre dans les vecteurs de features. Les positifs d'entraînement étant exclusivement S3 (541/541), la RF reste **explicitement restreinte à S3** à l'inférence, observation hors S3 signalée. Le protocole (seuils, fenêtres, fusion) a été **figé avant** le premier calcul de performance (`evidence/recette/protocole.txt`).

**Scripts de préparation :** `mission/probes/public_data.py` (téléchargement, vérification des empreintes, inventaire), `backend/study.py train|evaluate` (entraînement, export des arbres en JSON numérique, évaluation), `qa/slices.py` (découpage par identité, date et épisode).

**Tableau 1 — Sources de données et partitions train/test** (cf. tableau ci-dessus)

### 2.3 Moteur de règles et corrélation (baseline)

Le moteur de détection repose sur un fichier YAML de règles (`backend/rules/detection_rules.yaml`) et un fichier de séquences (`backend/rules/sequences.yaml`). Chaque règle documente son identifiant, sa catégorie, sa criticité, son score de base, sa correspondance MITRE ATT&CK, ses paramètres, son explication et sa remédiation.

**15 règles IAM** couvrent notamment : escalade de privilèges (IAM-001), permissions génériques *wildcard* (IAM-002), création suspecte ou multiple de clés d'accès (IAM-003, IAM-004), modification de politiques et versions par défaut (IAM-005, IAM-006, IAM-008), relations de confiance de rôle ouvertes (IAM-007), **altération de journalisation CloudTrail** (IAM-009), activité sensible du compte *root* (IAM-010), authentification console suspecte et *password spraying* (IAM-011), modifications MFA (IAM-012), IP source inhabituelle au regard de l'historique local (IAM-013), et deux règles de **séquence** (IAM-014, IAM-015).

**5 séquences corrélées** (même identité, fenêtre temporelle) : clé d'accès puis élévation (SEQ-001), provisionnement complet utilisateur/clé/politique (SEQ-002), clé puis relation de confiance (SEQ-003), **blindage de la journalisation puis escalade IAM** (SEQ-004, criticité maximale), désactivation MFA puis création de clé (SEQ-005).

La **baseline de volume** (méthode simple, lisible, conforme au mandat) compte le nombre d'événements d'un acteur dans une fenêtre de 15 minutes et signale au-delà d'un seuil calibré (34 événements, quantile 99 % sur la période de calibration).

### 2.4 Approche ML : Isolation Forest, Random Forest, combinaison

**Fenêtrage.** Chaque fenêtre couvre un quart d'heure UTC et un acteur stable. Les identités ambiguës sont isolées par événement et exclues des mesures par fenêtre (42 fenêtres écartées, contenant 36 événements positifs).

**Isolation Forest (non supervisé).** 128 arbres, 256 observations par échantillon. Entraînée sur 1 165 fenêtres stables des 18 et 19 février, **calibrée** sur 430 fenêtres distinctes du 20 février : le seuil est le quantile 99 % (0,6532) de la distribution de calibration, fixé sans regarder le jeu de test. Variables (9) : volume, actions distinctes, services distincts, proportion d'échecs, proportion d'écritures explicites, nombre d'événements IAM, sources et régions distinctes, fraction de `managementEvent` faux.

**Random Forest (supervisé).** 96 arbres, profondeur maximale 10, minimum 3 exemples par feuille, pondération `balanced_subsample`, graine 1301. Entraînée sur les 4 216 événements du lot *train* (541 positifs, tous S3) avec un encodage binaire des tokens `service`, `action`, `management`, `lecture`, `erreur`. Le score de classe positive ≥ 0,5 déclenche l'observation, **restreinte au service S3** (périmètre des données d'entraînement).

**Combinaison.** Un seul signal suffit à marquer une fenêtre (fonction OR : règle détectée, RF ≥ 0,5 sur S3, IF > seuil). Un score continu de classement est obtenu par le maximum des trois scores ramenés à leur échelle. Aucun des scores n'est calibré comme probabilité de compromission.

**Tableau 2 — Composants de la solution de détection**

| Composant | Ajustement et variables | Sortie |
|---|---|---|
| Règles | 15 règles + 5 séquences, score de base + bonus de séquence | Au moins une détection |
| Volume (baseline) | Événements / fenêtre 15 min par acteur | > 34 événements (calibré) |
| Isolation Forest | 128 arbres, calibration quantile 99 % (0,6532) | Score d'anomalie continu |
| Random Forest | 96 arbres, encodage binaire, `balanced_subsample` | Score de classe ≥ 0,5, périmètre S3 |
| Combinaison | OR des trois signaux | Marquage de fenêtre + classement continu |

Les modèles sont exportés en **tableaux JSON** (topologie + paramètres) avec vérification structurelle au chargement ; l'écart maximal avec scikit-learn est de 2,78 × 10⁻¹⁶ (tolérance 10⁻¹⁰). Aucun poids exécutable n'est chargé depuis l'interface, et aucune désérialisation de modèle téléversé n'est acceptée.

### 2.5 Conclusion

La solution combine des signaux complémentaires : les règles apportent l'interprétabilité et la conformité, la baseline de volume un point de comparaison honnête, l'IF la détection non supervisée de comportements inhabituels, et la RF l'apprentissage supervisé sur le périmètre où les étiquettes existent (S3). Les données sont publiques, documentées, partitionnées et protégées contre les fuites. Le chapitre suivant présente l'architecture technique et les modalités de réalisation.

---

## Chapitre 3 — Architecture technique et réalisation

### 3.1 Architecture de l'application

L'application adopte une architecture **monolithique modulaire** déployable en conteneur unique : FastAPI sert à la fois l'API REST (`/api/*`) et l'interface compilée (SPA React), PostgreSQL (ou SQLite pour le lanceur portable) assure la persistance, et un worker optionnel traite les files de collecte. La séparation des responsabilités est structurelle :

| Couche | Emplacement | Rôle |
|---|---|---|
| API | `backend/app/api/routes.py`, `backend/app/insights.py` | Endpoints REST (dashboard, événements, alertes, règles, sources, réglages, audit) |
| Services | `backend/app/services/` | Ingestion, normalisation, identités, détection, corrélation, scoring, ML |
| Domaine | `backend/app/models/db.py` | Entités SQLAlchemy (10 tables : événements, alertes, règles, identités, groupes, réglages, audit, jobs, prédictions) |
| Migrations | `backend/alembic/` | Révisions 0001–0003, baseline contrôlée |
| Frontend | `frontend/src/` | React 18 + TypeScript + Vite + Tailwind, 9 pages, routage React Router |
| Recette | `qa/` | Vérification des preuves, acceptance Playwright/PostgreSQL, courbes, slices |

![Architecture](rapport/figures/architecture.png)

**Figure 1 — Architecture logique de CloudTrail Sentinel** *(composants : interface React ↔ API FastAPI ↔ services d'analyse ↔ base de données ; worker de collecte optionnel)*

### 3.2 Langages et technologies

- **Backend :** Python 3.12, FastAPI 0.168, SQLAlchemy 2.0, Alembic 1.20, Pydantic 2, ijson (lecture incrémentale), boto3 (lecteur AWS optionnel, désactivé), scikit-learn 1.9.1, numpy 2.5.
- **Frontend :** React 18, TypeScript 5.7, Vite 8, Tailwind CSS 3, Recharts, Lucide React, React Router 7.
- **Données :** PostgreSQL 16 (production/test) et SQLite (lanceur portable), migrations Alembic.
- **Tests :** pytest 9 (+ pytest-cov, couverture 87 %), Vitest 4 + Testing Library, Playwright 1.66 (Chrome), httpx.
- **Exploitation :** Docker / Docker Compose, Make, `uv` ou pip, pip-audit, Ruff, `qa/verify.py` (empreintes et contrôles).
- **Sécurité :** mots de passe Argon2, sessions, CSP, en-têtes de sécurité, pseudonymisation HMAC-SHA256, durcissement des uploads (80 Mo max, extensions autorisées), CORS restreint, `no-new-privileges` en conteneur.

### 3.3 Mise en œuvre : installation et configuration

Le dépôt Git (`https://github.com/HamzaYazidi27/cloudtrail-sentinel`) contient l'intégralité des livrables : code source, README d'installation, scripts d'exécution, dépendances verrouillées (`backend/requirements.txt`, `frontend/package-lock.json`, `Dockerfile`, `docker-compose.yml`), jeux de tests et données d'exemple synthétiques (`data/scenarios`, 10 scénarios annotés).

**Installation en 5 commandes :**

```bash
git clone https://github.com/HamzaYazidi27/cloudtrail-sentinel.git
cd cloudtrail-sentinel
make doctor        # vérifie Python 3.12, Node, npm, outils PostgreSQL
make setup         # dépendances Python + build React
make admin         # migrations + compte administrateur initial
make up            # serveur sur 127.0.0.1:8765
```

Un lanceur portable (`Demarrer.command`) permet l'exécution sans prérequis cloud : il crée l'environnement, télécharge les quatre entrées publiques et propose le mot de passe administrateur au premier démarrage. Les commandes d'entraînement et d'évaluation sont `make train`, `make evaluate`, `make replay-public`, `make analyze` ; les contrôles de qualité sont `make test`, `make lint`, `make audit`, `make verify`. La collecte AWS réelle exige un mandat distinct et reste désactivée par défaut (`AWS_ENABLED=false`).

### 3.4 Interface, traçabilité et sécurité

L'interface comprend neuf vues : **Tableau de bord** (indicateurs, tendances, règles déclenchées), **Événements** (filtres, tri, export JSON, détail), **Alertes** (filtrage par sévérité/règle/statut, passage en investigation avec notes), **Détail d'alerte** (preuves, facteurs de risque, historique des statuts), **Vue IAM** (identités, groupes de corrélation), **Règles** (consultation et activation/désactivation), **Sources** (import de fichier, lot public, simulation), **Modèles et évaluations** (versions, métriques, détails de prédiction) et **Réglages** (réservée aux administrateurs).

**Traçabilité des décisions :** chaque alerte porte un identifiant régénéré (`ALT-…`), un score détaillé avec facteurs, des preuves expurgées, et un historique de statuts horodaté avec auteur et note ; toutes les actions sensibles (import, analyse, changement de statut, activation de modèle) sont enregistrées dans la table `audit_logs`, consultable via l'API `/api/audit-logs`. Les journaux serveur incluent un identifiant de requête unique par échange.

**Sécurité :** authentification obligatoire hors environnement de test, trois rôles (admin, analyst, reader), en-têtes CSP/`X-Frame-Options`/`nosniff`, refus de la configuration « production » avec SQLite ou CORS ouvert, séparation stricte des espaces *lab* et *live*, aucune écriture sur AWS, aucune journalisation de secret.

### 3.5 Tests et validation

| Niveau | Outil | Périmètre | Résultat |
|---|---|---|---|
| Unitaires backend | pytest + coverage | 11 fichiers, services, API, sécurité, scénarios | **155 tests, 0 échec, 87 %** de couverture |
| Unitaires frontend | Vitest + Testing Library | api, composants, format | **18 tests, 0 échec** |
| Intégration PostgreSQL | `qa/acceptance.py` (Playwright) | Imports simultanés, bail, restauration, export, persistance | **PASS** |
| Conteneurs | `qa/compose_test.py` | Build Docker, API + PostgreSQL, rejeu | **PASS** |
| Preuves | `qa/verify.py` (+ `--self-test`) | Empreintes des preuves, cohérence des métriques | 6 altérations **rejetées** |
| Dépendances | pip-audit, npm audit | requirements verrouillées | 0 vulnérabilité signalée |

La recette a reproduit et corrigé une régression de référence : sur le lot de 4 216 événements, l'analyse renvoyait HTTP 500 (collision d'unicité sur `iam_identities.arn`) et le compteur AWS comptait à tort les fichiers importés comme une collecte directe. Après correction (regroupement des identités par type de principal, partition, compte et identifiants stables), l'analyse renvoie HTTP 200, crée 6 alertes et n'ajoute ni événement ni nouvelle alerte au second passage (idempotence vérifiée).

### 3.6 Conclusion

L'architecture monolithique modulaire, les technologies éprouvées et la séparation stricte des couches permettent une application locale maintenable et déployable en conteneur. L'interface couvre le cycle d'investigation complet et la traçabilité est assurée de bout en bout. Les tests et la recette automatisée valident la livraison. Le chapitre suivant expose l'évaluation IA et ses résultats.

---

## Chapitre 4 — Évaluation, résultats et limites

### 4.1 Protocole d'évaluation et baseline

Le protocole public *public-v1* a été **figé avant tout calcul de performance** (empreintes de code et de règles conservées dans `evidence/recette/protocole.txt`). L'évaluation porte sur le lot **TestOn** (24 087 événements, 24 079 uniques, 2 585 positifs) qui **précède** l'entraînement RF (avril) et qui n'a servi à aucun réglage de seuil. Une fenêtre est **positive** dès qu'un de ses événements est étiqueté positif.

- **Baseline 1 — Règles :** détection du moteur de règles, attribuée à l'événement déclencheur.
- **Baseline 2 — Volume :** nombre d'événements par fenêtre d'acteur (méthode simple et lisible exigée par le mandat).
- **Approche principale — IF et RF** : scores continus, seuils fixés avant l'évaluation (quantile 99 % calibré ; 0,5 pour la RF restreinte à S3).
- **Combinaison :** OR des trois signaux ; classement continu par maximum des scores normalisés.

Les métriques publiées : matrice de confusion (VP/FP/FN/VN), précision, rappel, F1, Average Precision (classement continu), faux positifs pour 1 000 négatifs, et prévalence de référence (2,38 % sur les 504 fenêtres éligibles retenues ; 42 fenêtres écartées pour identité ambiguë).

### 4.2 Résultats sur le jeu de test séparé

**Tableau 3 — Évaluation par fenêtre — tous les services (504 fenêtres, 12 positives)**

| Détecteur | VP | FP | FN | VN | Précision | Rappel | F1 | AP | FP/1000 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Règles | 1 | 18 | 11 | 474 | 5,3 % | 8,3 % | 0,065 | 0,105 | 36,6 |
| Volume (baseline) | 7 | 51 | 5 | 441 | 12,1 % | 58,3 % | 0,200 | 0,396 | 103,7 |
| Isolation Forest | 8 | 53 | 4 | 439 | 13,1 % | 66,7 % | 0,219 | 0,267 | 107,7 |
| Random Forest | 8 | 42 | 4 | 450 | 16,0 % | 66,7 % | 0,258 | 0,130 | 85,4 |
| Combinaison | 12 | 75 | 0 | 417 | 13,8 % | 100 % | 0,242 | 0,096 | 152,4 |

![Courbes PR](rapport/figures/courbes-evaluation.png)

**Figure 2 — Courbes précision–rappel des cinq détecteurs sur le jeu de test**

![Métriques](rapport/figures/metrics-comparison.png)

**Figure 3 — Comparaison des métriques (tous services / Management)**

**Tableau 4 — Évaluation par fenêtre — périmètre Management (474 fenêtres, 7 positives)**

| Détecteur | VP | FP | FN | VN | Précision | Rappel | F1 | AP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Règles | 1 | 18 | 6 | 449 | 5,3 % | 14,3 % | 0,077 | 0,156 |
| Volume | 2 | 31 | 5 | 436 | 6,1 % | 28,6 % | 0,100 | 0,037 |
| Isolation Forest | 1 | 20 | 6 | 447 | 4,8 % | 14,3 % | 0,071 | 0,061 |
| **Random Forest** | **6** | **6** | **1** | **461** | **50,0 %** | **85,7 %** | **0,632** | **0,470** |
| Combinaison | 6 | 42 | 1 | 425 | 12,5 % | 85,7 % | 0,218 | 0,201 |

Lecture : sur l'ensemble des services, **aucune approche n'est exploitable en automatique** — la meilleure précision (16 % pour la RF) impose encore 42 revues inutiles pour 8 fenêtres pertinentes. La combinaison couvre tous les positifs (rappel 100 %) mais impose 75 revues inutiles pour 12 fenêtres pertinentes. Sur le périmètre **Management**, le périmètre où les règles de conformité opèrent réellement, la **Random Forest domine nettement** (F1 0,632, précision 50 %) — résultat cohérent avec la couverture des événements IAM dans les labels. Une étude chronologique complémentaire (IF ajustée en février, mesurée le 4 avril) donne 88,9 % de précision et 66,7 % de rappel sur 192 fenêtres, signalant une forte dépendance à la période.

**Volume d'alertes et délai.** Le calendrier comporte des lacunes : sur les trois journées présentes dans le corpus, la combinaison signale 8, 55 et 24 fenêtres, soit **29 fenêtres signalées par journée présente** — un chiffre à ne pas confondre avec un volume journalier prévisible en entreprise. Le **délai médian de clôture théorique** d'une fenêtre est de **565,5 secondes** (fermeture de fenêtre − premier événement) ; il exclut le transport AWS et reflète la granularité de l'analyse (quart d'heure). Un délai mesuré sur collecte réelle reste à obtenir lors de la recette AWS autorisée.

### 4.3 Analyse des erreurs et limites de généralisation

**Tableau 5 — Analyse des erreurs par service (TestOn)**

| Service | Événements uniques | Positifs | VP RF | FP RF | VP règles | FP règles |
|---|---:|---:|---:|---:|---:|---:|
| IAM | 967 | 6 | 0 | 0 | 2 | 20 |
| STS | 474 | 2 | 0 | 0 | 0 | 0 |
| S3 | 8 866 | 2 577 | 653 | 1 201 | 0 | 0 |
| Ensemble | 24 079 | 2 585 | 653 | 1 201 | 2 | 20 |

**Constats clés :**
1. **La RF manque les six positifs IAM et les deux STS** — biais structurel : les 541 positifs d'entraînement sont tous S3. C'est la limite principale de l'approche supervisée et elle est documentée plutôt que masquée.
2. **Désaccord entre labels et règles :** les critères d'une règle de conformité et les étiquettes du corpus ne désignent pas nécessairement la même cible ; un « faux positif » signifie ici un désaccord avec les étiquettes, pas nécessairement une erreur métier.
3. **Distribution des faux positifs** de la combinaison : 25 S3, 18 IAM, 17 DynamoDB, 14 Lambda, 1 KMS. Le calendrier comporte des lacunes (8, 55 et 24 fenêtres signalées sur trois journées présentes) : ce chiffre ne permet pas de prévoir un volume journalier en entreprise.
4. **Périmètre Management instable :** les résultats changent fortement selon la catégorie de journaux (la RF passe de F1 0,258 à 0,632) — la catégorie des événements est un facteur déterminant.
5. **Fenêtres écartées :** 42 fenêtres pour identité ambiguë contiennent 36 événements positifs — l'attribution d'identité conditionne la mesure elle-même.

### 4.4 Scénario de vérification en direct (base vide → prédiction retrouvée)

Le mandat exige une vérification en direct partant d'une base vide et retrouvant une prédiction **grâce à son identifiant**. Ce scénario a été exécuté dans la recette (`evidence/recette/acceptance.json`) et se rejoue en sept étapes :

1. **Base neuve** : `SENTINEL_HOME` vierge, migrations (`make admin`), compte administrateur créé.
2. **Import** : lot public `train` (4 216 événements) via « Analyser le lot public » — 4 216 ajouts, 0 écartés, en 2,3 s.
3. **Analyse** : HTTP 200, **6 alertes** créées, 4 216 paires de scores persistées.
4. **Rejeu** : second passage → 0 événement ajouté, 0 nouvelle alerte (idempotence).
5. **Retrouver la prédiction par son identifiant** : événement `e374de02…` (action `CreatePolicy`), fenêtre `b132cfa7…`, modèle `356f0e0c…` — consultable dans la vue **Modèles** : RF 0,0469 (hors périmètre S3 → abstention explicite), IF 0,6432 (sous le seuil 0,6532), règle IAM-002 → alerte `ALT-D0B4DC88`.
6. **Investigation** : note d'analyste sans donnée sensible → statut « en investigation ».
7. **Persistance** : déconnexion, redémarrage du serveur, reconnexion → prédiction, alerte et note retrouvées à l'identique.

Les 4 216 paires de scores ont en outre été **confrontées au calcul hors ligne** (écart maximal 0, tolérance 10⁻¹⁶) et la vue Modèles présente le détail des variables de chaque fenêtre.

### 4.5 Limitations du projet et perspectives

- **Modèles en observation uniquement :** aucune décision automatique n'est fondée sur les scores ML ; les alertes opérationnelles restent issues des règles. Les scores ne sont pas des probabilités de compromission.
- **Pas de validation métier :** la précision en entreprise reste inconnue ; le corpus est contrôlé (charges automatisées, scénarios de laboratoire) et ne constitue pas une vérité terrain d'exploitation.
- **Collecte AWS non réalisée :** la validation en lecture seule (`LookupEvents`, S3) exige un mandat distinct et reste à mener ; aucune écriture AWS n'a été effectuée.
- **Dérive temporelle :** les écarts entre février et avril montrent une forte dépendance aux périodes ; une surveillance de dérive et un réentraînement périodique sont à prévoir.
- **Perspectives :** étendre les étiquettes aux services IAM/STS pour la RF, ajouter une calibration des scores, mesurer le délai de détection réel, intégrer la vérification d'intégrité des journaux CloudTrail, et mener la recette AWS en lecture seule sur périmètre autorisé.

### 4.6 Conclusion

Le protocole figé et le jeu de test séparé permettent une lecture honnête des résultats : couverture vs faux positifs, échec documenté sur IAM/STS, et une décision d'exploitation claire (règles pour les alertes, modèles en observation). Le chapitre final conclut le rapport.

---

## Conclusion générale

Ce projet a permis de concevoir, développer et évaluer **CloudTrail Sentinel**, une application web locale de détection d'activités suspectes dans les journaux AWS CloudTrail. La solution combine un moteur de 15 règles IAM et 5 séquences corrélées cartographiées MITRE ATT&CK, une baseline de volume, un Isolation Forest non supervisé et un Random Forest supervisé, le tout évalué sur un jeu de test public séparé de l'entraînement selon un protocole figé.

Les résultats montrent qu'**aucune approche n'est exploitable seule en automatique** sur l'ensemble des services (meilleure précision : 16 %), mais que le **Random Forest excelle sur le périmètre Management** (F1 0,632, précision 50 %), tandis que la combinaison de signaux couvre 100 % des positifs au prix de 75 faux positifs. Ces constats, assortis de l'analyse des erreurs par service (échec documenté sur IAM et STS), ont conduit à une décision d'exploitation claire : **règles pour les alertes, modèles en observation**.

Sur le plan technique, l'application est entièrement testée (155 tests Python, 18 tests d'interface, recette PostgreSQL/Docker/Playwright), traçable (journal d'audit, notes d'analyste, manifeste de preuves) et reproductible (`qa/verify.py` contrôle les empreintes). La pseudonymisation des identités, la séparation des espaces *lab*/*live* et l'absence d'écriture AWS répondent aux contraintes de confidentialité du mandat.

**Perspectives :** extension des étiquettes à IAM/STS pour l'approche supervisée, calibration des scores, surveillance de dérive et réentraînement, vérification d'intégrité des journaux, et validation AWS en lecture seule sur périmètre autorisé — étapes nécessaires avant toute mise en production. Sur le plan pédagogique, ce projet a illustré l'importance d'une évaluation honnête : un résultat modeste mais rigoureux vaut mieux qu'un score élevé obtenu avec du data leakage.

---

## Répartition des contributions du binôme

**Tableau 7 — Répartition des contributions du binôme**

| Membre | Contributions principales |
|---|---|
| **Hamza Yazidi** | — Étude préallable, partitionnement et documentation des données ; — Moteur de détection (règles YAML, séquences, corrélation) ; — Entraînement et export des modèles (IF, RF) et protocole d'évaluation ; — Rédaction du présent rapport. *(`*à ajuster selon la répartition réelle*`) |
| **Ayoub Ouijili** | — Architecture backend (API FastAPI, ingestion, pseudonymisation, migrations) ; — Interface React (9 vues, investigation, exports) ; — Tests et recette (pytest, Vitest, Playwright, Docker) ; — Documentation d'installation et d'exploitation. *(`*à ajuster selon la répartition réelle*`) |

> **Note :** compléter ce tableau avec la répartition réelle du travail avant la soutenance (chiffres de contribution optionnels : nombre de commits, de fichiers, de tests).

---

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

---

## Annexe A — Écrans de l'application

**Figure 4 — Tableau de bord après le lot de recette**

![Tableau de bord](../evidence/recette/tableau.png)

**Figure 5 — Vue Modèles et évaluations**

![Modèles](../evidence/recette/modeles.png)

---

*Fin du rapport — CloudTrail Sentinel, projet IA Cybersécurité 2026/2027.*
