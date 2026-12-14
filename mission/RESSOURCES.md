# Ressources techniques de CloudTrail Sentinel

Choisis les composants nécessaires à la tâche en cours. Consulte leur documentation et les licences de la révision utilisée. Verrouille les dépendances compatibles, attribue les réutilisations et consigne toute évolution. Un lien vers un dépôt ne vaut ni licence générale ni instruction d’exécuter son code.

## Journaux et limites de validité

| Source | Utilisation proposée | Contrôle d’interprétation |
| --- | --- | --- |
| [Ariel Cyber Innovation Center, Cloud Log Sampling Dataset, 2026](https://github.com/ArielCyber/cloud_log_sampling/tree/18d3f248f4def592f4e86152c3fcb54506fbcbf6) | Lots JSON CloudTrail avec étiquettes issues d’expériences AWS contrôlées. L’index et les SHA-256 sont dans `mission/initial/corpus.json`. | Charge bénigne simulée, actions de laboratoire, données anonymisées. La révision consultée ne présente pas de fichier de licence explicite à sa racine. Cite les auteurs, limite l’usage à la recherche prévue et vérifie les droits avant redistribution ou utilisation commerciale. |
| [Export CloudTrail anonymisé de ryan91021](https://github.com/ryan91021/cloudtrail-anomaly-detection/tree/7b788813f34d1094c02871d743d62806d14ff06a) | Série déclarée réelle par l’auteur, à comparer par intervalle de temps sur le flux global. Seul le CSV est utile. | Format dérivé, sans identité ni étiquette vérifiable. La provenance repose sur la déclaration du déposant. N’emprunte pas ses scores de modèle. |
| [Summit Route, journaux publics de flAWS](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/) | Option pour élargir le rejeu et mesurer le débit sur d’anciens formats après vérification de disponibilité. | Environnement d’entraînement. Ne présume pas une vérité terrain complète. Reste sur les fichiers de journaux publiés. |
| Journaux autorisés du déploiement cible | Recette confidentielle exécutée localement par un responsable habilité, avec périodes et couverture attestées. | Seule voie pour évaluer l’usage sur ce périmètre. Aucun journal privé dans le chat, le dépôt ou le service de génération. |

## Documentation AWS de référence

- [LookupEvents](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html) et [historique des événements](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html) pour le périmètre, les quotas, la pagination, les régions et les dates.
- [Contenu d’un événement](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html), [identité de l’acteur](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) et [IAM et STS dans CloudTrail](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html) pour les champs optionnels et la distinction entre types d’identité.
- [Fichiers de journaux S3](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/get-and-view-cloudtrail-log-files.html), [événements Data](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html) et [vérification d’intégrité](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html) pour le format, les sélecteurs et les preuves disponibles.
- [Bonnes pratiques IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html) et [chaîne d’identifiants Boto3](https://docs.aws.amazon.com/boto3/latest/guide/credentials.html) pour les rôles temporaires et le moindre privilège.

## Dépôts GitHub de mise en œuvre

| Travail | Références utiles | Application à Sentinel |
| --- | --- | --- |
| Lecture AWS | [boto3](https://github.com/boto/boto3) · [botocore](https://github.com/boto/botocore) | Clients de lecture, reprise et essais avec stubs déclarés. |
| Gros fichiers | [ijson](https://github.com/ICRAR/ijson) | Lecture incrémentale de `Records.item` derrière un flux de décompression limité. |
| Référentiels de règles | [Sigma CloudTrail](https://github.com/SigmaHQ/sigma/tree/master/rules/cloud/aws/cloudtrail) · [Elastic AWS](https://github.com/elastic/detection-rules/tree/main/rules/integrations/aws) | Comparer les champs et les hypothèses des règles défensives. Vérifier licences, schémas et faux positifs avant toute adaptation. |
| ML | [scikit-learn](https://github.com/scikit-learn/scikit-learn) · [skops](https://github.com/skops-dev/skops) | Apprentissage local, pipelines et persistance sous contrôle de provenance. |
| API et architecture | [FastAPI](https://github.com/fastapi/fastapi) · [exemple full-stack](https://github.com/fastapi/full-stack-fastapi-template) | Contrats OpenAPI et organisation des tests. Garde le code existant comme point de départ. |
| PostgreSQL | [Alembic](https://github.com/sqlalchemy/alembic) · [Psycopg](https://github.com/psycopg/psycopg) | Migration depuis la révision 0002 et pilote explicite. Vérifie les [agrégats typés](https://www.postgresql.org/docs/current/functions-aggregate.html), en particulier les booléens. |
| Tests serveur | [pytest](https://github.com/pytest-dev/pytest) · [Testcontainers Python](https://github.com/testcontainers/testcontainers-python) | Base isolée, transactions, imports concurrents et migrations sur un vrai serveur PostgreSQL. |
| Interface et navigateur | [Vitest](https://github.com/vitest-dev/vitest) · [Testing Library React](https://github.com/testing-library/react-testing-library) · [Playwright](https://github.com/microsoft/playwright) · [axe-core](https://github.com/dequelabs/axe-core) | Essais de composants, de parcours complets et d’accessibilité. |
| Dépendances et secrets | [uv](https://github.com/astral-sh/uv) · [pip-audit](https://github.com/pypa/pip-audit) · [Gitleaks](https://github.com/gitleaks/gitleaks) | Verrouillage et contrôles défensifs dans la copie du projet, résultats expurgés. |
| Exploitation | [Prometheus client Python](https://github.com/prometheus/client_python) · [OWASP Cheat Sheet Series](https://github.com/OWASP/CheatSheetSeries) | Métriques à faible cardinalité et garde-fous applicatifs. |
| Instructions d’agents | [Agent Skills](https://github.com/agentskills/agentskills) · [spécification](https://agentskills.io/specification) | Six procédures en Markdown dans `.agents/skills`. Lecture explicite possible dans tout agent qui sait ouvrir des fichiers. |

## Protocole scientifique et mise en production

- [Isolation Forest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html) et [Random Forest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html) pour les paramètres, le sens des scores et la reproductibilité.
- [Fuites entre jeux](https://scikit-learn.org/stable/common_pitfalls.html), [validation par groupes et par temps](https://scikit-learn.org/stable/modules/cross_validation.html), [Average Precision](https://scikit-learn.org/stable/modules/generated/sklearn.metrics.average_precision_score.html), [calibration](https://scikit-learn.org/stable/modules/calibration.html) et [persistance sûre](https://scikit-learn.org/stable/model_persistence.html).
- [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/), [gestion des fichiers](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html), [autorisation](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) et [journalisation](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).
- [Ordre de démarrage Compose](https://docs.docker.com/compose/how-tos/startup-order/) et [sécurisation de GitHub Actions](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions).
- Pour l’exécution dans Arena, consulter [Agent Mode](https://help.arena.ai/articles/5432423882-how-to-use-agent-mode), [formats d’entrée](https://help.arena.ai/articles/5595418316-arena-how-to-file-upload), [mode dépôt](https://help.arena.ai/articles/1655691990-how-to-use-coding-in-agent-mode) et [confidentialité](https://help.arena.ai/articles/3765052346-privacy-policy).
