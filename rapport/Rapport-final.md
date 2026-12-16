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
| Figure 3 : Diagramme de cas d'utilisation | Acteurs et fonctionnalités du système | 17 |
| Figure 4 : Diagramme de classes | Entités du modèle de données | 19 |
| Figure 5 : Diagramme de séquence | Flux d'import et d'analyse | 21 |
| Figure 6 : Diagramme d'activité | Pipeline de détection | 22 |
| Figure 7 : Architecture de l'application | Couches React / FastAPI / services / base | 25 |
| Figure 8 : Interface — tableau de bord | Vue d'après le lot de recette | 29 |
| Figure 9 : Interface — modèles et évaluations | Versions et métriques des modèles | 31 |
| Figure 10 : Courbes précision–rappel | Cinq détecteurs sur le jeu de test | 33 |
| Figure 11 : Comparaison des métriques | Tous services / Management | 34 |

---

## Liste des tableaux

| Tableau | Description | Page |
|---|---|---|
| Tableau 1 : Objectifs du projet | Objectifs généraux et critères d'acceptation | 6 |
| Tableau 2 : Contributions de l'équipe | Répartition du travail du binôme | 10 |
| Tableau 3 : Besoins fonctionnels | Fonctionnalités attendues | 15 |
| Tableau 4 : Besoins non fonctionnels | Contraintes qualité | 16 |
| Tableau 5 : Technologies utilisées | Stack technique complète | 26 |
| Tableau 6 : Sources de données | Corpus, périodes, partitions train/test | 27 |
| Tableau 7 : Composants de la détection | Règles, baseline, IF, RF, combinaison | 32 |
| Tableau 8 : Évaluation — tous les services | Matrices de confusion et métriques | 33 |
| Tableau 9 : Évaluation — périmètre Management | Matrices de confusion et métriques | 34 |
| Tableau 10 : Analyse des erreurs par service | VP/FP RF et règles par service | 35 |
| Tableau 11 : Tests et validation | Niveaux de test et résultats | 36 |
| Tableau 12 : Mesures de performance | Débit, latence, mémoire | 37 |

---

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

L'adoption massive des infrastructures cloud a déplacé le périmètre de sécurité des organisations vers des systèmes multi-comptes, multi-régions et fortement dynamiques. AWS CloudTrail, journal de contrôle natif de la plateforme, produit une trace de chaque appel d'API, ce qui en fait une source privilégiée pour la détection d'intrusion. Cependant, l'exploitation de ces journaux se heurte à deux difficultés : le volume important d'événements quotidiens, majoritairement légitimes, et la rareté des signaux d'escalade de privilèges ou de persistance, souvent noyés dans le bruit. Les solutions commerciales existantes sont coûteuses, parfois opaques et envoient les journaux vers des services externes, ce qui pose des contraintes de confidentialité.

Ce projet s'inscrit dans le module *Intelligence Artificielle pour la Cybersécurité* de l'EMSI et répond à un besoin réel : disposer d'un outil **local, reproductible et traçable** capable d'analyser des journaux CloudTrail, de détecter des mises en configuration et des séquences d'actions suspectes via des règles explicites, et de comparer honnêtement des approches d'apprentissage automatique — supervisée et non supervisée — à une baseline simple, sur un jeu de test rigoureusement séparé de l'entraînement.

Le présent rapport est organisé comme suit : le premier chapitre présente le contexte général du projet et la problématique ; le deuxième décrit la conduite et la gestion du projet au sein du binôme ; le troisième expose l'analyse et la conception, besoins et modélisation UML ; le quatrième détaille l'architecture technique, les technologies et la mise en œuvre, y compris les résultats d'évaluation ; enfin, la conclusion générale résume les apports du projet et annonce les perspectives.

---

## Chapitre 1 : Contexte général du projet

### 1.1 Introduction

Dans les environnements AWS, la sécurité repose sur le modèle de confiance partagée du fournisseur et sur la responsabilité de l'entreprise pour ses identités, ses permissions et ses données. Les comptes AWS gèrent des dizaines de milliers d'appels d'API par jour : création de politiques IAM, attribution de clés d'accès, ouverture de relations de confiance de rôles, modifications de trails CloudTrail, opérations de stockage S3, etc. Un attaquant ayant obtenu un accès initial cherche classiquement à **élargir ses privilèges** (escalade IAM), **créer des backdoors** (clés d'accès, rôles de confiance), **désactiver la surveillance** (StopLogging, DeleteTrail) puis **pérenniser son accès**. Ces motifs correspondent aux tactiques *Initial Access*, *Privilege Escalation*, *Persistence* et *Defense Evasion* du cadre MITRE ATT&CK.

Les outils de détection existants (IDS cloud, SIEM commerciaux) souffrent de trois défauts récurrents : (i) des règles génériques génèrent un volume de faux positifs qui sature les équipes SOC ; (ii) l'usage de modèles d'apprentissage automatique s'accompagne rarement d'une évaluation honnête — le jeu de test étant souvent contaminé par l'entraînement ; (iii) l'analyse des journaux hors de l'infrastructure de l'entreprise impose un transfert de données sensible.

### 1.2 Présentation du projet

#### 1.2.1 L'École Marocaine des Sciences de l'Ingénieur (EMSI)

L'EMSI forme des ingénieurs d'application dans les domaines de l'informatique et des réseaux. Le présent projet est réalisé dans le cadre du module *Intelligence Artificielle pour la Cybersécurité*, qui porte sur l'application des techniques d'apprentissage automatique aux problématiques de sécurité des systèmes d'information.

#### 1.2.2 CloudTrail Sentinel

CloudTrail Sentinel est une application web locale d'analyse de journaux AWS CloudTrail. Elle importe des fichiers de journaux (JSON, JSONL, gzip), les normalise, pseudonymise les identités, applique un moteur de règles de détection IAM et calcule des scores issus de deux modèles d'apprentissage automatique entraînés localement. Une interface d'investigation permet de consulter les événements, les alertes, les identités, les règles et les modèles, d'annoter les détections et de suivre leur statut.

#### 1.2.3 Périmètre et environnement

Le projet est livré en mode **laboratoire avec authentification** : la collecte AWS réelle est désactivée (`AWS_ENABLED=false`) et aucun appel n'est effectué vers le cloud. Les données utilisées sont exclusivement des corpus publics de recherche et des scénarios fictifs de laboratoire. Aucun scan ni test n'a été réalisé sur une cible tierce.

### 1.3 Problématique

Comment détecter de manière fiable les activités suspectes — notamment d'escalade de privilèges et de réduction de journalisation — dans des journaux CloudTrail volumineux, **en local**, avec des résultats **traçables et réévaluables** ?

Trois exigences en découlent :
1. **Détection multi-signal** : combiner des règles explicites (interprétables, auditables) et des modèles d'apprentissage (capables de repérer des comportements inhabituels non couverts par les règles).
2. **Évaluation rigoureuse** : comparer les approches sur un jeu de test **séparé** de l'entraînement, avec une baseline honnête, et publier les métriques (précision, rappel, F1, Average Precision) plutôt que de sur-promettre.
3. **Exploitabilité opérationnelle** : fournir une interface d'investigation avec traçabilité des décisions (notes d'analyste, journal d'audit), sans dépendre de services cloud externes.

### 1.4 Cadre du projet

#### 1.4.1 Présentation du projet

Le projet porte sur la version **CloudTrail Sentinel 2.0.0**, application web de laboratoire livrée avec authentification. Le dépôt Git du projet contient l'intégralité des livrables : code source, README d'installation, scripts d'exécution, dépendances verrouillées, jeux de tests et données d'exemple synthétiques.

#### 1.4.2 Objectifs généraux et spécifiques du projet

**Tableau 1 — Objectifs du projet**

| # | Objectif | Critère d'acceptation |
|---|---|---|
| O1 | Importer et normaliser des journaux CloudTrail (JSON, JSONL, gzip) | 4 216 événements importés, rejeu idempotent (0 ajout) |
| O2 | Détecter les configurations et séquences IAM suspectes | 15 règles + 5 séquences, alertes créées et dédupliquées |
| O3 | Calculer des scores de modèles sur fenêtres d'acteur | Scores IF et RF persistés, mode observation |
| O4 | Évaluer rigoureusement les approches | Baseline vs ML sur jeu de test séparé, métriques publiées |
| O5 | Fournir une interface d'investigation complète | Dashboard, alertes, notes, export, persistance |
| O6 | Garantir la traçabilité et la reproductibilité | Journal d'audit, manifeste de recette, `qa/verify.py` |

### 1.5 Missions et tâches

Les tâches réalisées couvrent l'ensemble de la chaîne : étude préalable et répartition des données ; conception du schéma de base (entités événements, alertes, identités, corrélations, prédictions) ; implémentation du moteur de détection (matchers YAML, corrélation de séquences, facteurs de risque) ; implémentation de l'ingestion (lecture bornée ijson, récépissés, pseudonymisation HMAC-SHA256) ; entraînement et export des forêts (scikit-learn 1.9.1, graine 1301) ; développement de l'interface React ; mise en place des tests (pytest, Vitest, Playwright) et de la recette automatisée ; rédaction de la documentation d'installation et d'exploitation.

### 1.6 Conclusion

Le contexte cloud rend la détection d'activités IAM suspectes critique et les approches existantes insatisfaisantes sur les plans du coût, de l'opacité et de la confidentialité. La problématique et les objectifs définis encadrent une solution locale, multi-signal, évaluée avec rigueur et traçable de bout en bout. Le chapitre suivant décrit la conduite et la gestion du projet au sein du binôme.

---

## Chapitre 2 : Conduite et gestion de projet

### 2.1 Introduction

La réussite d'un projet de développement logiciel repose autant sur la qualité technique que sur l'organisation du travail. Ce chapitre présente la structure de l'équipe, la méthodologie adoptée, les outils de collaboration utilisés et le planning suivi pour mener à bien le projet CloudTrail Sentinel.

### 2.2 Structure et organisation de l'équipe projet

Le projet est réalisé par un binôme d'étudiants de l'EMSI, composé de deux membres équivalents en responsabilités, chacun endossant un ensemble de tâches complémentaires couvrant l'ensemble de la chaîne de développement.

**Tableau 2 — Contributions de l'équipe**

| Membre | Contributions principales |
|---|---|
| **Hamza Yazidi** | Étude préallable, partitionnement et documentation des données ; Moteur de détection (règles YAML, séquences, corrélation) ; Entraînement et export des modèles (IF, RF) et protocole d'évaluation ; Rédaction du présent rapport. |
| **Ayoub Ouijili** | Architecture backend (API FastAPI, ingestion, pseudonymisation, migrations) ; Interface React (9 vues, investigation, exports) ; Tests et recette (pytest, Vitest, Playwright, Docker) ; Documentation d'installation et d'exploitation. |

> *Note : compléter la répartition réelle du travail avant la soutenance (chiffres de contribution optionnels : nombre de commits, de fichiers, de tests).*

### 2.3 Méthodologies de gestion de projet utilisées

Le projet a été conduit selon une approche **itérative et incrémentale** : chaque fonctionnalité est développée, testée puis intégrée avant de passer à la suivante. Cette approche permet de disposer en permanence d'une version exécutable et de détecter tôt les régressions.

Les livraisons ont été versionnées à chaque étape significative via Git, avec des messages de commit explicites décrivant la modification apportée. Les tests automatisés ont été exécutés à chaque livraison, garantissant que les évolutions n'introduisent pas de régression.

### 2.4 Outils de collaboration

Le projet s'appuie sur les outils suivants :

- **Git / GitHub** : contrôle de version du code source, historique complet des modifications, dépôt distant accessible à l'équipe.
- **Make** : automatisation des commandes récurrentes (installation, build, tests, entraînement, évaluation).
- **Docker / Docker Compose** : conteneurisation de l'application et de sa base de données pour garantir la reproductibilité de l'environnement.
- **pytest / Vitest / Playwright** : suites de tests automatisés (backend, interface, parcours navigateur).

### 2.5 Diagramme de Gantt

Le planning ci-dessous retrace les grandes phases du projet, de l'étude préalable à la soutenance.

![Gantt](rapport/figures/gantt.png)

**Figure 2 : Diagramme de Gantt — Planning du projet CloudTrail Sentinel**

### 2.6 Conclusion

L'organisation du binôme, la méthodologie itérative et les outils de collaboration (Git, Make, Docker, suites de tests) ont permis de conduire le projet de manière structurée, avec une version exécutable permanente et des livraisons versionnées. Le chapitre suivant présente l'analyse et la conception du système.

---

## Chapitre 3 : Analyse et conception

### 3.1 Introduction

L'étude conceptuelle est une étape cruciale dans le cycle de vie du développement de tout système d'information. Ce chapitre présente les besoins fonctionnels et non fonctionnels du projet, puis la modélisation du système à l'aide des diagrammes UML.

### 3.2 Besoins fonctionnels

**Tableau 3 — Besoins fonctionnels**

| # | Besoin | Description |
|---|---|---|
| BF1 | Import de journaux | Import de fichiers CloudTrail (JSON, JSONL, gzip) ou du lot public, avec récépissé et provenance |
| BF2 | Analyse | Normalisation, pseudonymisation des identités, détection par règles et calcul des scores ML |
| BF3 | Consultation des événements | Liste paginée, filtres (risque, statut, source, région, scénario), tri, export JSON, détail |
| BF4 | Gestion des alertes | Liste filtrable, détail avec preuves et facteurs de risque, changement de statut, notes d'analyste |
| BF5 | Vue IAM | Consultation des identités et des groupes de corrélation |
| BF6 | Gestion des règles | Consultation et activation/désactivation des règles de détection |
| BF7 | Modèles et évaluations | Consultation des versions de modèles, métriques et détails de prédiction |
| BF8 | Administration | Gestion des comptes, des réglages et du journal d'audit (réservé aux administrateurs) |

### 3.3 Besoins non fonctionnels

**Tableau 4 — Besoins non fonctionnels**

| # | Besoin | Description |
|---|---|---|
| BNF1 | Sécurité | Authentification obligatoire, trois rôles (admin, analyst, reader), mots de passe Argon2, en-têtes CSP |
| BNF2 | Confidentialité | Pseudonymisation HMAC-SHA256 des identités, aucune donnée envoyée à l'extérieur |
| BNF3 | Performance | Import et analyse de 4 216 événements en moins de 3 secondes ; lectures API sous 25 ms |
| BNF4 | Traçabilité | Journal d'audit de toutes les actions sensibles, notes horodatées avec auteur |
| BNF5 | Reproductibilité | Dépendances verrouillées, graine fixe, manifeste de recette vérifiable |
| BNF6 | Portabilité | Exécution locale (macOS/Linux) ou en conteneur Docker, sans compte cloud requis |

### 3.4 Modélisation avec les diagrammes UML

#### 3.4.1 Diagramme de cas d'utilisation

Le diagramme ci-dessous identifie les acteurs du système (Analyste et Administrateur) et les fonctionnalités principales qu'ils utilisent.

![Cas d'utilisation](rapport/figures/uml-cas-utilisation.png)

**Figure 3 : Diagramme de cas d'utilisation**

#### 3.4.2 Diagramme de classe

Le diagramme de classes modélise les principales entités du système et leurs relations : les événements CloudTrail, les alertes de sécurité, les règles de détection, les identités IAM, les prédictions des modèles et les comptes opérateurs.

![Classes](rapport/figures/uml-classes.png)

**Figure 4 : Diagramme de classes**

#### 3.4.3 Diagramme de séquence

Le diagramme de séquence illustre le flux principal : connexion de l'analyste, import d'un fichier de journaux (lecture bornée et pseudonymisation), puis lancement de l'analyse qui applique les règles et calcule les scores avant de persister les alertes et les prédictions.

![Séquence](rapport/figures/uml-sequence.png)

**Figure 5 : Diagramme de séquence**

#### 3.4.4 Diagramme d'activité

Le diagramme d'activité décrit le pipeline de détection : de l'import des journaux jusqu'à la création d'une alerte ou à la simple persistance d'une prédiction en mode observation, en passant par la pseudonymisation, le fenêtrage par acteur et l'application des signaux de détection.

![Activité](rapport/figures/uml-activite.png)

**Figure 6 : Diagramme d'activité**

### 3.5 Conclusion

L'analyse et la conception ont permis de clarifier les besoins fonctionnels et non fonctionnels du système et de modéliser ses principales entités et interactions à l'aide des diagrammes UML. Le chapitre suivant présente l'architecture technique et la mise en œuvre du projet.

---

## Chapitre 4 : Architecture technique

### 4.1 Architecture de l'application

L'application adopte une architecture **monolithique modulaire** déployable en conteneur unique : FastAPI sert à la fois l'API REST (`/api/*`) et l'interface compilée (SPA React), PostgreSQL (ou SQLite pour le lanceur portable) assure la persistance, et un worker optionnel traite les files de collecte. La séparation des responsabilités est structurelle : couche API (routes REST), couche services (ingestion, normalisation, détection, ML), couche domaine (entités SQLAlchemy) et couche présentation (React).

![Architecture](rapport/figures/architecture.png)

**Figure 7 : Architecture de l'application**

### 4.2 Langages et technologies utilisées

#### 4.2.1 Développement du back end avec Python et FastAPI

Le back end est développé en **Python 3.12** avec le framework **FastAPI**, qui fournit des contrats d'API auto-documentés (OpenAPI), une validation des données via Pydantic et de bonnes performances asynchrones. La persistance est assurée par **SQLAlchemy 2.0** avec des migrations **Alembic**. La lecture incrémentale des gros fichiers de journaux utilise **ijson**, et les clients AWS optionnels reposent sur **boto3** (désactivés par défaut).

#### 4.2.2 Développement du front end avec React

L'interface est développée avec **React 18** et **TypeScript**, compilée par **Vite** et stylée avec **Tailwind CSS**. Les graphiques sont produits par **Recharts**, la navigation par **React Router** et les icônes par **Lucide React**. L'interface est testée avec **Vitest** et **Testing Library**.

#### 4.2.3 Base de données

Le projet utilise **PostgreSQL 16** en environnement de test et de production conteneurisée, et **SQLite** pour le lanceur portable. Le schéma comprend dix tables : événements, alertes, règles, identités, groupes de corrélation, réglages, journal d'audit, jobs d'import, prédictions et opérateurs. Les migrations sont gérées par Alembic.

#### 4.2.4 Communication et sécurité

La communication entre le front end et le back end repose sur des appels REST en JSON. La sécurité est assurée par : l'authentification obligatoire (sessions), les trois rôles d'autorisation, le hachage Argon2 des mots de passe, la pseudonymisation HMAC-SHA256 des identités, les en-têtes de sécurité (CSP, X-Frame-Options, nosniff), le durcissement des uploads (80 Mo maximum, extensions autorisées) et la séparation stricte des espaces laboratoire et d'exploitation.

#### 4.2.5 Outils de collaboration

Le projet utilise **Git** et **GitHub** pour le contrôle de version, **Make** pour l'automatisation des commandes, **Docker** pour la conteneurisation, **Ruff** et **pip-audit** pour le contrôle de qualité des dépendances, et **pytest**, **Vitest** et **Playwright** pour les tests.

### 4.3 Plateforme et outils de développement

Le développement a été réalisé sous **macOS** (Apple Silicon) avec **Python 3.12**, **Node.js 24+** et **npm**. L'interface a été développée avec **Visual Studio Code** ; l'API a été testée avec les documents **Swagger/OpenAPI** générés par FastAPI (`/api/docs`). La recette a utilisé **Chrome** via Playwright et une instance **PostgreSQL 16**.

### 4.4 Mise en œuvre

#### 4.4.1 Données et protocole d'évaluation

Les données proviennent exclusivement de **jeux publics** et de **scénarios fictifs de laboratoire** ; aucune donnée privée ni scan de cible tierce n'a été utilisé.

**Tableau 6 — Sources de données**

| Source | Période UTC 2026 | Lignes | Positifs | Usage |
|---|---|---:|---:|---|
| ArielCyber — `base_a.zip` | 18–20 fév. | 16 495 | 0 | Calibration de l'Isolation Forest |
| ArielCyber — `train_labeled_a.zip` | 27–28 avr. | 4 216 | 541 (tous S3) | Entraînement de la RF et régression |
| ArielCyber — `TestOn` | 17 fév.–4 avr. | 24 087 | 2 585 | Évaluation finale séparée |
| ryan91021 — `dataset.csv` | 7 janv.–25 fév. | 26 550 | aucun | Étude indépendante par heure |

**Licence :** le corpus ArielCyber est publiquement accessible (usage recherche, citation des auteurs ; pas de licence explicite à la racine) ; le CSV est déclaré anonymisé par son auteur ; le code est sous licence MIT. **Schéma :** événements au format natif CloudTrail (`eventID`, `eventTime`, `eventName`, `eventSource`, `awsRegion`, `userIdentity`, `requestParameters`, `errorCode`, `readOnly`, `managementEvent`, `eventCategory`) ; les archives étiquetées ajoutent `should_sample` et `attack_name` ; le CSV comporte 9 colonnes dérivées sans identité ni étiquette. **Partition :** aucun `eventID` commun entre lots, aucune clé d'acteur commune TestOn ↔ entraînement, étiquettes hors des vecteurs de features, protocole figé avant calcul (`evidence/recette/protocole.txt`). **Scripts :** `mission/probes/public_data.py`, `backend/study.py train|evaluate`, `qa/slices.py`.

#### 4.4.2 Interface de connexion

L'application impose une authentification dès le premier accès. Au premier démarrage, le lanceur crée un compte administrateur local dont le mot de passe est défini par l'opérateur (14 à 256 caractères). Trois rôles sont disponibles : administrateur, analyste et lecteur.

#### 4.4.3 Tableau de bord

La page d'accueil présente les indicateurs clés (nombre d'événements, d'alertes, d'identités), les tendances temporelles, la répartition des alertes par sévérité et par règle, ainsi que les dernières détections.

![Tableau de bord](../evidence/recette/tableau.png)

**Figure 8 : Interface — tableau de bord**

#### 4.4.4 Consultation des événements

La vue Événements permet de consulter les journaux importés avec pagination, recherche plein texte, filtres (niveau de risque, statut, source, région, scénario), tri par colonne, export JSON filtré et affichage du détail complet de chaque événement.

#### 4.4.5 Gestion des alertes et investigation

La vue Alertes liste les détections avec leurs filtres (sévérité, règle, statut). Le détail d'une alerte affiche les preuves expurgées, les facteurs de risque, l'historique des statuts et permet d'ajouter des notes d'analyste horodatées. Le passage en investigation et la clôture sont tracés dans le journal d'audit.

#### 4.4.6 Modèles et évaluations

La vue Modèles présente les versions de modèles actives (empreinte SHA-256), les métriques d'évaluation et le détail des prédictions, y compris les abstentions avec leur motif explicite.

![Modèles](../evidence/recette/modeles.png)

**Figure 9 : Interface — modèles et évaluations**

**Tableau 7 — Composants de la détection**

| Composant | Ajustement et variables | Sortie |
|---|---|---|
| Règles | 15 règles + 5 séquences, score de base + bonus | Au moins une détection |
| Volume (baseline) | Événements / fenêtre 15 min par acteur | > 34 événements (calibré) |
| Isolation Forest | 128 arbres, calibration quantile 99 % (0,6532) | Score d'anomalie continu |
| Random Forest | 96 arbres, encodage binaire, `balanced_subsample` | Score de classe ≥ 0,5, périmètre S3 |
| Combinaison | OR des trois signaux | Marquage de fenêtre + classement |

#### 4.4.7 Résultats de l'évaluation et analyse des erreurs

L'évaluation porte sur le lot **TestOn** (24 087 événements, 2 585 positifs), séparé de l'entraînement. Une fenêtre est positive dès qu'un de ses événements l'est. Parmi les 504 fenêtres éligibles (42 écartées pour identité ambiguë), 12 sont positives (prévalence 2,38 %).

**Tableau 8 — Évaluation — tous les services (504 fenêtres, 12 positives)**

| Détecteur | VP | FP | FN | VN | Précision | Rappel | F1 | AP | FP/1000 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Règles | 1 | 18 | 11 | 474 | 5,3 % | 8,3 % | 0,065 | 0,105 | 36,6 |
| Volume (baseline) | 7 | 51 | 5 | 441 | 12,1 % | 58,3 % | 0,200 | 0,396 | 103,7 |
| Isolation Forest | 8 | 53 | 4 | 439 | 13,1 % | 66,7 % | 0,219 | 0,267 | 107,7 |
| Random Forest | 8 | 42 | 4 | 450 | 16,0 % | 66,7 % | 0,258 | 0,130 | 85,4 |
| Combinaison | 12 | 75 | 0 | 417 | 13,8 % | 100 % | 0,242 | 0,096 | 152,4 |

![Courbes PR](rapport/figures/courbes-evaluation.png)

**Figure 10 : Courbes précision–rappel**

**Tableau 9 — Évaluation — périmètre Management (474 fenêtres, 7 positives)**

| Détecteur | VP | FP | FN | VN | Précision | Rappel | F1 | AP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Règles | 1 | 18 | 6 | 449 | 5,3 % | 14,3 % | 0,077 | 0,156 |
| Volume | 2 | 31 | 5 | 436 | 6,1 % | 28,6 % | 0,100 | 0,037 |
| Isolation Forest | 1 | 20 | 6 | 447 | 4,8 % | 14,3 % | 0,071 | 0,061 |
| **Random Forest** | **6** | **6** | **1** | **461** | **50,0 %** | **85,7 %** | **0,632** | **0,470** |
| Combinaison | 6 | 42 | 1 | 425 | 12,5 % | 85,7 % | 0,218 | 0,201 |

![Métriques](rapport/figures/metrics-comparison.png)

**Figure 11 : Comparaison des métriques**

Le volume d'alertes se monte à **29 fenêtres signalées par journée présente** (8, 55 et 24 sur trois journées) ; le **délai médian de clôture théorique** est de **565,5 secondes**. L'analyse des erreurs par service (Tableau 10) révèle que la RF **manque les six positifs IAM et les deux STS** — biais structurel lié aux 541 positifs d'entraînement tous S3.

**Tableau 10 — Analyse des erreurs par service (TestOn)**

| Service | Uniques | Positifs | VP RF | FP RF | VP règles | FP règles |
|---|---:|---:|---:|---:|---:|---:|
| IAM | 967 | 6 | 0 | 0 | 2 | 20 |
| STS | 474 | 2 | 0 | 0 | 0 | 0 |
| S3 | 8 866 | 2 577 | 653 | 1 201 | 0 | 0 |
| Ensemble | 24 079 | 2 585 | 653 | 1 201 | 2 | 20 |

#### 4.4.8 Tests et recette

**Tableau 11 — Tests et validation**

| Niveau | Outil | Résultat |
|---|---|---|
| Unitaires backend | pytest + coverage | 155 tests · 0 échec · 87 % de couverture |
| Unitaires frontend | Vitest + Testing Library | 18 tests · 0 échec |
| Intégration | Playwright + PostgreSQL 16 | Imports simultanés, restauration, export : PASS |
| Conteneurs | Docker Compose | Build + API + rejeu : PASS |
| Preuves | `qa/verify.py --self-test` | 6 altérations de preuves rejetées |
| Dépendances | pip-audit · npm audit | 0 vulnérabilité signalée |

**Tableau 12 — Mesures de performance**

| Lignes reçues | Secondes | Entrées/s | RSS en Mio |
|---:|---:|---:|---:|
| 500 | 0,3050 | 1 639 | 269,6 |
| 2 000 | 1,0077 | 1 985 | 282,4 |
| 13 895 | 6,4112 | 2 167 | 271,1 |

#### 4.4.9 Scénario de vérification en direct

Le mandat exige une vérification partant d'une base vide et retrouvant une prédiction grâce à son identifiant : base neuve → import du lot public (4 216 événements, 2,3 s) → 6 alertes créées → rejeu idempotent (0 ajout) → retrouver l'événement `e374de02…` (action `CreatePolicy`) dans la vue Modèles (RF 0,0469 hors S3, IF 0,6432) → alerte `ALT-D0B4DC88` passée en investigation avec note → persistance après redémarrage. Les 4 216 paires de scores ont été confrontées au calcul hors ligne (écart maximal 0).

### 4.5 Conclusion

Le quatrième chapitre a détaillé l'architecture technique de l'application : l'architecture monolithique modulaire, les technologies utilisées (Python/FastAPI, React, PostgreSQL), les outils de développement et la mise en œuvre complète, y compris les données, les interfaces, les résultats d'évaluation, les tests et le scénario de vérification. Le chapitre final conclut le projet.

---

## Conclusion générale et perspectives

Ce rapport a présenté le développement de **CloudTrail Sentinel**, une application web locale de détection d'activités suspectes dans les journaux AWS CloudTrail. L'objectif principal était de concevoir une solution combinant un moteur de règles IAM explicite et des modèles d'apprentissage automatique, évalués rigoureusement sur un jeu de test séparé de l'entraînement.

Les résultats obtenus montrent que le **Random Forest domine nettement sur le périmètre Management** (F1 0,632, précision 50 %), que la **combinaison de signaux couvre 100 % des positifs** au prix de 75 faux positifs, et qu'aucune approche n'est exploitable seule en automatique sur l'ensemble des services. L'analyse des erreurs a documenté sans complaisance l'échec de la RF sur IAM et STS, liée au biais des données d'entraînement (positifs tous S3). Ces constats ont conduit à une décision d'exploitation claire : **les règles restent la source des alertes opérationnelles et les modèles sont maintenus en mode observation**.

Sur le plan technique, l'application est entièrement testée (155 tests Python, 18 tests d'interface, recette PostgreSQL/Docker/Playwright), traçable (journal d'audit, notes d'analyste, manifeste de preuves) et reproductible (`qa/verify.py`). La pseudonymisation des identités, la séparation des espaces laboratoire et d'exploitation, et l'absence d'écriture AWS répondent aux contraintes de confidentialité du mandat.

**Perspectives :** extension des étiquettes à IAM/STS pour l'approche supervisée, calibration des scores, surveillance de dérive et réentraînement périodique, vérification d'intégrité des journaux CloudTrail, et validation AWS en lecture seule sur périmètre autorisé — étapes nécessaires avant toute mise en production. Sur le plan pédagogique, ce projet a illustré l'importance d'une évaluation honnête : un résultat modeste mais rigoureux vaut mieux qu'un score élevé obtenu avec du data leakage.

---

## Annexe

**Annexe A — Écrans de l'application**

![Tableau de bord](../evidence/recette/tableau.png)

![Modèles](../evidence/recette/modeles.png)

**Annexe B — Courbes d'évaluation**

![Courbes](rapport/figures/courbes-evaluation.png)

**Annexe C — Régénération des figures**

Les figures de ce rapport sont régénérables depuis les rapports JSON de la recette :

```bash
python qa/figures.py evidence/recette   # courbes PR
python rapport/build_rapport.py         # reconstruit le DOCX
```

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
