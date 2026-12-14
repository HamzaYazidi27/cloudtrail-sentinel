---
name: sentinel-collecte
description: Implémenter ou contrôler la provenance, le traitement incrémental et les connecteurs CloudTrail en lecture seule de Sentinel.
---

# Conserver une chaîne de provenance vérifiable

Écris un contrat commun de lot et de reçu pour les fichiers, le rejeu public et les connecteurs. La provenance est assignée côté serveur. Conserve le canal de réception, la nature du corpus, les contrôles d’intégrité, la période, la source logique et la clé de reprise. Distingue les observations du même événement de l’événement canonique. Conserve les reçus de réimport. Une empreinte locale vérifie les octets reçus, seule une preuve séparée permet de soutenir leur origine.

## Reprise après interruption

Pour LookupEvents, fige les bornes de chaque tranche. Garde des paramètres identiques sur chaque page et un débit partagé par compte et région. Respecte 50 résultats au plus par requête, deux requêtes par seconde et les 90 derniers jours. Rends visible toute troncature. Enregistre le lot avec son état avant de faire avancer le curseur. Si un jeton est périmé, rejoue la tranche bornée avec dédoublonnage. Prévois un recouvrement pour le retard et un rattrapage périodique. Aucune promesse de couverture des événements Data par cet appel.

Pour les journaux S3 déjà autorisés, traite les fichiers `.json.gz` sous les seuls préfixes configurés. Accepte le format organisation si prévu. Distingue digests et événements. Conserve identité de l’objet, version si possible et empreinte de contenu. Ne suppose pas qu’un ETag soit un SHA-256. Rattrape les arrivées tardives, même avec une clé antérieure au dernier objet traité. Ne crée ni trail, ni stockage, ni abonnement. Le service du produit reste en lecture seule.

## Comptabilité du lot

Distingue les entrées brutes, acceptées nouvelles, répétées dans le lot, déjà connues, conflictuelles et rejetées. Vérifie que ces catégories exclusives couvrent le total. Si le contenu est illisible avant dénombrement, rends le compte inconnu et consigne l’échec du fichier. Exerce les fichiers tronqués, les types invalides, les gros lots, les tentatives concurrentes, les délais et les pages hors ordre. Un seul lot en échec ne doit jamais donner un statut de synchronisation complète.
