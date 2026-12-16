#!/usr/bin/env python3
"""Génère presentation/CloudTrail-Sentinel-Soutenance.pptx (18 slides).
pip install python-pptx
"""
from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.util import Emu, Inches, Pt

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "CloudTrail-Sentinel-Soutenance.pptx"
FIG = ROOT.parent / "rapport" / "figures"
EV = ROOT.parent / "evidence" / "recette"

BLUE = RGBColor(0x1A, 0x73, 0xE8)
DARK = RGBColor(0x20, 0x21, 0x24)
GREY = RGBColor(0x5F, 0x63, 0x68)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
LIGHT = RGBColor(0xF1, 0xF3, 0xF4)
GREEN = RGBColor(0x13, 0x73, 0x33)
RED = RGBColor(0xC5, 0x22, 0x1F)


def add_slide(prs, title, subtitle=None):
    layout = prs.slide_layouts[6]  # blank
    slide = prs.slides.add_slide(layout)
    # bandeau titre
    bar = slide.shapes.add_shape(1, 0, 0, prs.slide_width, Inches(1.05))
    bar.fill.solid()
    bar.fill.fore_color.rgb = BLUE
    bar.line.fill.background()
    tf = bar.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.4)
    tf.margin_top = Inches(0.12)
    p = tf.paragraphs[0]
    p.text = title
    p.font.size = Pt(26)
    p.font.bold = True
    p.font.color.rgb = WHITE
    if subtitle:
        p2 = tf.add_paragraph()
        p2.text = subtitle
        p2.font.size = Pt(13)
        p2.font.color.rgb = RGBColor(0xD2, 0xE3, 0xFC)
    # pied de page
    foot = slide.shapes.add_textbox(0, prs.slide_height - Inches(0.45), prs.slide_width, Inches(0.4))
    fp = foot.text_frame.paragraphs[0]
    fp.text = "CloudTrail Sentinel · IA Cybersécurité 2026/2027"
    fp.font.size = Pt(10)
    fp.font.color.rgb = GREY
    fp.alignment = PP_ALIGN.RIGHT
    return slide


def bullets(slide, items, left=0.5, top=1.35, width=12.3, height=5.4, size=16, level_step=0.32):
    box = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = box.text_frame
    tf.word_wrap = True
    first = True
    for item in items:
        level = 0
        text = item
        if isinstance(item, tuple):
            text, level = item
        p = tf.paragraphs[0] if first else tf.add_paragraph()
        first = False
        p.text = ("• " if level == 0 else "– ") + text
        p.level = 0
        p.font.size = Pt(size if level == 0 else size - 2)
        p.font.color.rgb = DARK if level == 0 else GREY
        p.space_after = Pt(6)
        if level:
            p.left = Inches(0.35 * level)
    return box


def table(slide, headers, rows, left=0.5, top=1.4, width=12.3, font_size=12):
    shape = slide.shapes.add_table(len(rows) + 1, len(headers),
                                   Inches(left), Inches(top), Inches(width),
                                   Inches(0.4 * (len(rows) + 1)))
    tbl = shape.table
    for j, h in enumerate(headers):
        cell = tbl.cell(0, j)
        cell.text = h
        for p in cell.text_frame.paragraphs:
            p.font.size = Pt(font_size)
            p.font.bold = True
            p.font.color.rgb = WHITE
        cell.fill.solid()
        cell.fill.fore_color.rgb = BLUE
    for i, row in enumerate(rows, start=1):
        for j, v in enumerate(row):
            cell = tbl.cell(i, j)
            cell.text = str(v)
            for p in cell.text_frame.paragraphs:
                p.font.size = Pt(font_size)
                p.font.color.rgb = DARK
            if i % 2 == 0:
                cell.fill.solid()
                cell.fill.fore_color.rgb = LIGHT
    return tbl


def picture(slide, path, left, top, width=None, height=None):
    kwargs = {}
    if width:
        kwargs["width"] = Inches(width)
    if height:
        kwargs["height"] = Inches(height)
    return slide.shapes.add_picture(str(path), Inches(left), Inches(top), **kwargs)


def main():
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)

    # 1 — Page de titre
    s = prs.slides.add_slide(prs.slide_layouts[6])
    band = s.shapes.add_shape(1, 0, 0, prs.slide_width, Inches(3.4))
    band.fill.solid(); band.fill.fore_color.rgb = BLUE; band.line.fill.background()
    tb = s.shapes.add_textbox(Inches(0.7), Inches(0.7), Inches(12), Inches(2.6))
    tf = tb.text_frame; tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = "CloudTrail Sentinel"
    p.font.size = Pt(44); p.font.bold = True; p.font.color.rgb = WHITE
    p2 = tf.add_paragraph()
    p2.text = "Analyse locale des journaux AWS CloudTrail\nDétection par règles IAM et évaluation de modèles d'apprentissage automatique"
    p2.font.size = Pt(20); p2.font.color.rgb = RGBColor(0xD2, 0xE3, 0xFC)
    tb2 = s.shapes.add_textbox(Inches(0.7), Inches(4.1), Inches(12), Inches(2.4))
    tf2 = tb2.text_frame; tf2.word_wrap = True
    for txt, sz, bold in [
        ("École Marocaine des Sciences de l'Ingénieur (EMSI)", 16, True),
        ("Projet de contrôle continu — Intelligence Artificielle pour la Cybersécurité", 18, True),
        ("Binôme : Hamza Yazidi · Ayoub Ouijili — Encadrant : [Nom Prénom]", 16, False),
        ("Soutenance : semaine du 21 décembre 2026 · Année 2026/2027", 16, False),
        ("Dépôt : github.com/HamzaYazidi27/cloudtrail-sentinel", 16, False),
    ]:
        p = tf2.add_paragraph() if tf2.paragraphs[0].text else tf2.paragraphs[0]
        p.text = txt; p.font.size = Pt(sz); p.font.bold = bold; p.font.color.rgb = DARK

    # 2 — Sommaire
    s = add_slide(prs, "Sommaire")
    bullets(s, [
        "1. Introduction — contexte et enjeux de la sécurité cloud",
        "2. Problématique et objectifs",
        "3. Solution proposée — détection multi-signal",
        "4. Données et protocole d'évaluation",
        "5. Architecture et technologies",
        "6. Réalisation et configuration (installation, tests)",
        "7. Résultats d'évaluation et analyse des erreurs",
        "8. Limitations et perspectives",
        "9. Conclusion",
        "10. Démonstration (7 minutes)",
    ], size=18)

    # 3 — Introduction
    s = add_slide(prs, "1. Introduction", "Contexte : la sécurité des environnements cloud")
    bullets(s, [
        "AWS CloudTrail = journal de contrôle natif : trace chaque appel d'API (IAM, S3, STS, …)",
        "Un attaquant cherche classiquement : escalade de privilèges → backdoors → désactivation de la surveillance (StopLogging) → pérennisation",
        "Motifs MITRE ATT&CK : Initial Access · Privilege Escalation · Persistence · Defense Evasion",
        "Volume massif d'événements, majoritairement légitimes → les signaux suspects sont rares et noyés dans le bruit",
        "Solutions commerciales : coûteuses, opaques, envoient les journaux vers des services externes (contrainte de confidentialité)",
        "Notre parti pris : outil LOCAL, REPRODUCTIBLE et TRAÇABLE, 100 % hors cloud externe",
    ], size=17)

    # 4 — Problématique
    s = add_slide(prs, "2. Problématique et objectifs")
    box = s.shapes.add_textbox(Inches(0.5), Inches(1.3), Inches(12.3), Inches(1.4))
    tf = box.text_frame; tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = ("Comment détecter de manière fiable les activités suspectes (escalade IAM, "
              "réduction de journalisation) dans des journaux CloudTrail volumineux, EN LOCAL, "
              "avec des résultats traçables et réévaluables ?")
    p.font.size = Pt(19); p.font.bold = True; p.font.color.rgb = BLUE
    bullets(s, [
        "Exigence 1 — Détection multi-signal : règles explicites (interprétables) + modèles ML (comportements inhabituels)",
        "Exigence 2 — Évaluation rigoureuse : baseline honnête, jeu de test SÉPARÉ de l'entraînement, métriques publiées",
        "Exigence 3 — Exploitabilité : interface d'investigation, traçabilité des décisions, aucune donnée envoyée à l'extérieur",
        "Objectifs : import idempotent · 15 règles + 5 séquences · scores IF/RF en observation · recette automatisée",
    ], top=3.0, size=16)

    # 5 — Solution proposée
    s = add_slide(prs, "3. Solution proposée", "CloudTrail Sentinel — détection multi-signal")
    bullets(s, [
        "Ingestion : lecture bornée (ijson), récépissés, provenance, gzip/JSON/JSONL, lot public ou fichier",
        "Pseudonymisation : HMAC-SHA256 local (privacy.key) sur ARN, compte, IP, politiques — aucun secret en clair",
        "Moteur de règles : 15 règles IAM + 5 séquences corrélées (même identité, fenêtre temporelle), MITRE ATT&CK",
        "Baseline de volume : > 34 événements / fenêtre 15 min par acteur (méthode simple exigée par le mandat)",
        "Isolation Forest (non supervisé) : 128 arbres, seuil calibré quantile 99 % (0,6532) sur fenêtres bénignes",
        "Random Forest (supervisé) : 96 arbres, encodage binaire, entraînée sur 4 216 événements (541 positifs S3)",
        "Combinaison : OR des signaux pour le marquage + classement continu par score normalisé",
        "Décision : règles = alertes opérationnelles · modèles = MODE OBSERVATION",
    ], size=15)

    # 6 — Données
    s = add_slide(prs, "4. Données et protocole d'évaluation")
    table(s, ["Source", "Période 2026", "Lignes", "Positifs", "Usage"], [
        ["ArielCyber — base_a.zip", "18–20 fév.", "16 495", "0", "Calibration IF"],
        ["ArielCyber — train_labeled", "27–28 avr.", "4 216", "541 (S3)", "Entraînement RF"],
        ["ArielCyber — TestOn", "17 fév.–4 avr.", "24 087", "2 585", "Évaluation finale"],
        ["ryan91021 — dataset.csv", "7 janv.–25 fév.", "26 550", "aucun", "Étude horaire"],
    ], top=1.35, font_size=13)
    bullets(s, [
        "Licence : corpus publics (usage recherche, citation des auteurs) · code MIT · aucun scan de cible tierce",
        "Partition : aucun eventID commun entre lots · aucune clé d'acteur commune TestOn ↔ entraînement",
        "Anti-leakage : étiquettes hors vecteurs (pas de scénario, acteur, eventID, nom de fichier) · protocole FIGÉ avant calcul",
        "Scripts : mission/probes/public_data.py · backend/study.py train|evaluate · qa/slices.py",
    ], top=4.1, size=15)

    # 7 — Architecture
    s = add_slide(prs, "5. Architecture", "Monolithe modulaire : React ↔ FastAPI ↔ services ↔ base")
    picture(s, FIG / "architecture.png", 1.2, 1.35, width=10.9)

    # 8 — Technologies
    s = add_slide(prs, "5. Technologies et dépôt Git")
    table(s, ["Couche", "Technologies"], [
        ["Backend", "Python 3.12 · FastAPI · SQLAlchemy · Alembic · ijson · scikit-learn 1.9.1 · numpy"],
        ["Frontend", "React 18 · TypeScript · Vite · Tailwind · Recharts · React Router"],
        ["Données", "PostgreSQL 16 (prod/test) · SQLite (lanceur portable) · migrations Alembic"],
        ["Tests", "pytest (155 tests, couv. 87 %) · Vitest (18) · Playwright/Chrome · Docker Compose"],
        ["Sécurité", "Argon2 · sessions · CSP · HMAC-SHA256 · uploads durcis · AWS désactivé (lab)"],
    ], top=1.35, font_size=13)
    bullets(s, [
        "Dépôt GitHub versionné : code, README d'installation, scripts (Makefile, Demarrer.command), dépendances verrouillées, jeux de tests",
        "Vérification indépendante : python3.12 qa/verify.py (empreintes des preuves) + --self-test (6 altérations rejetées)",
    ], top=4.9, size=15)

    # 9 — Réalisation : installation
    s = add_slide(prs, "6. Réalisation et configuration", "Installation en 5 commandes")
    box = s.shapes.add_textbox(Inches(0.5), Inches(1.35), Inches(12.3), Inches(2.6))
    tf = box.text_frame; tf.word_wrap = True
    code = ("git clone https://github.com/HamzaYazidi27/cloudtrail-sentinel.git\n"
            "cd cloudtrail-sentinel\n"
            "make doctor        # vérifie Python 3.12, Node, npm, outils PostgreSQL\n"
            "make setup         # dépendances Python + build React\n"
            "make admin         # migrations + compte administrateur initial\n"
            "make up            # serveur sur 127.0.0.1:8765")
    p = tf.paragraphs[0]; p.text = code
    p.font.name = "Consolas"; p.font.size = Pt(16); p.font.color.rgb = DARK
    bullets(s, [
        "Lanceur portable Demarrer.command : aucun compte cloud ni jeton requis",
        "Commandes : make train / evaluate / replay-public / analyze · make test / lint / audit / verify",
        "Docker : docker compose (PostgreSQL 16 + API + worker optionnel), `no-new-privileges`, AWS_ENABLED=false",
        "Traçabilité : journal d'audit (audit_logs) + notes d'analyste horodatées + X-Request-ID",
        "Rôles : admin / analyst / reader · environnements lab / live strictement séparés",
    ], top=4.2, size=15)

    # 10 — Interface
    s = add_slide(prs, "6. Interface d'investigation", "9 vues : dashboard · événements · alertes · IAM · règles · sources · modèles · réglages")
    picture(s, EV / "tableau.png", 0.6, 1.4, height=5.2)
    picture(s, EV / "modeles.png", 6.9, 1.4, height=5.2)

    # 11 — Résultats : tableau
    s = add_slide(prs, "7. Résultats — évaluation sur jeu de test séparé",
                  "TestOn · 504 fenêtres 15 min · 12 positives · prévalence 2,38 %")
    table(s, ["Détecteur", "VP", "FP", "Précision", "Rappel", "F1", "AP"], [
        ["Règles", "1", "18", "5,3 %", "8,3 %", "0,065", "0,105"],
        ["Volume (baseline)", "7", "51", "12,1 %", "58,3 %", "0,200", "0,396"],
        ["Isolation Forest", "8", "53", "13,1 %", "66,7 %", "0,219", "0,267"],
        ["Random Forest", "8", "42", "16,0 %", "66,7 %", "0,258", "0,130"],
        ["Combinaison", "12", "75", "13,8 %", "100 %", "0,242", "0,096"],
    ], top=1.45, font_size=13)
    bullets(s, [
        "Périmètre Management (474 fenêtres) : RF domine — précision 50 %, rappel 85,7 %, F1 0,632",
        "Aucune approche n'est exploitable seule en automatique en global (meilleure précision : 16 %)",
    ], top=4.7, size=15)

    # 12 — Résultats : courbes
    s = add_slide(prs, "7. Courbes précision–rappel", "Tous les services · périmètre Management")
    picture(s, FIG / "courbes-evaluation.png", 0.7, 1.35, width=11.9)

    # 13 — Analyse des erreurs
    s = add_slide(prs, "7. Analyse des erreurs", "Ce que le jeu de test révèle — sans complaisance")
    table(s, ["Service", "Uniques", "Positifs", "VP RF", "FP RF", "VP règles"], [
        ["IAM", "967", "6", "0", "0", "2"],
        ["STS", "474", "2", "0", "0", "0"],
        ["S3", "8 866", "2 577", "653", "1 201", "0"],
        ["Ensemble", "24 079", "2 585", "653", "1 201", "2"],
    ], top=1.35, font_size=13)
    bullets(s, [
        "La RF MANQUE les 6 positifs IAM et 2 STS — biais structurel : les 541 positifs d'entraînement sont tous S3",
        "Labels ≠ règles de conformité : un « faux positif » = désaccord avec les étiquettes du corpus",
        "42 fenêtres écartées pour identité ambiguë (36 positifs) — l'attribution d'identité conditionne la mesure",
        "Faux positifs de la combinaison : 25 S3 · 18 IAM · 17 DynamoDB · 14 Lambda · 1 KMS",
    ], top=4.3, size=15)

    # 14 — Tests
    s = add_slide(prs, "7. Tests et recette", "Application correcte, testée, compréhensible")
    table(s, ["Niveau", "Outil", "Résultat"], [
        ["Unitaires backend", "pytest + coverage", "155 tests · 0 échec · 87 % de couverture"],
        ["Unitaires frontend", "Vitest + Testing Library", "18 tests · 0 échec"],
        ["Intégration", "Playwright + PostgreSQL 16", "Imports simultanés, restauration, export : PASS"],
        ["Conteneurs", "Docker Compose", "Build + API + rejeu : PASS"],
        ["Preuves", "qa/verify.py --self-test", "6 altérations de preuves rejetées"],
        ["Dépendances", "pip-audit · npm audit", "0 vulnérabilité signalée"],
    ], top=1.35, font_size=13)
    bullets(s, [
        "Régression corrigée : HTTP 500 (collision iam_identities.arn) → HTTP 200, 6 alertes, rejeu idempotent (0 ajout)",
        "Performance : 4 216 événements importés + analysés en 2,3 s · ~2 000 entrées/s · p95 des lectures API ≈ 20,6 ms",
    ], top=5.0, size=15)

    # 15 — Limitations
    s = add_slide(prs, "8. Limitations et perspectives")
    bullets(s, [
        "Modèles en OBSERVATION uniquement — aucune décision automatique sur les scores ; pas de probabilités de compromission",
        "Pas de validation métier : corpus contrôlé (scénarios de laboratoire) ≠ vérité terrain d'exploitation",
        "Collecte AWS non réalisée (mandat requis) — aucune écriture AWS effectuée, lecture seule à valider",
        "Dérive temporelle forte : résultats février vs avril très différents → surveillance de dérive à prévoir",
        "Perspectives : étiquettes IAM/STS pour la RF · calibration des scores · délai de détection réel · intégrité des journaux CloudTrail",
        "Principe assumé : un résultat modeste mais rigoureux vaut mieux qu'un score élevé avec du data leakage",
    ], size=16)

    # 16 — Conclusion
    s = add_slide(prs, "9. Conclusion")
    bullets(s, [
        "Solution complète : analyse locale de journaux CloudTrail, détection IAM multi-signal, interface d'investigation, traçabilité intégrale",
        "Évaluation honnête : baseline vs IF/RF/combinaison sur jeu de test SÉPARÉ, protocole figé, échecs documentés (IAM/STS)",
        "Décision d'exploitation claire : RÈGLES = alertes · MODÈLES = observation avec prédictions consultables",
        "Qualité logicielle : 155+18 tests, recette PostgreSQL/Docker/Playwright, preuves vérifiables (qa/verify.py)",
        "Cadrage respecté : données publiques uniquement, analyse 100 % locale, aucun gros modèle, aucun service de langage",
        "Apports pédagogiques : protocole anti-leakage, baseline honnête, séparation stricte entraînement/test, traçabilité des décisions",
    ], size=17)

    # 17 — Démonstration
    s = add_slide(prs, "10. Démonstration (7 minutes)", "Sur une entrée nouvelle non vue à l'entraînement")
    bullets(s, [
        "1. Démarrage : bash ./Demarrer.command → 127.0.0.1:8765 (authentification admin)",
        "2. Sources de données → « Analyser le lot public » : 4 216 événements importés, 6 alertes créées (2,3 s)",
        "3. Alertes → ouvrir l'alerte IAM-002 (CreatePolicy, event e374de02…) : preuves, facteurs de risque, score RF 0,0469 hors S3, IF 0,6432",
        "4. Investigation : note d'analyste sans donnée sensible → statut « en investigation » → persistance après redémarrage",
        "5. Entrée NOUVELLE hors entraînement : import du lot TestOn (scénario non vu) → détection de séquence IAM-014/015 (blindage journalisation + escalade)",
        "6. Modèles et évaluations : version 356f0e0c…, courbes PR, détail d'une prédiction, export JSON filtré",
        "7. Déconnexion + relance : les données et notes sont retrouvées · aucun journal n'est envoyé à l'extérieur",
    ], size=15)

    # 18 — Références / questions
    s = add_slide(prs, "Références et questions")
    bullets(s, [
        "Corpus : ArielCyber Cloud Log Sampling (github.com/ArielCyber/cloud_log_sampling) · ryan91021/cloudtrail-anomaly-detection",
        "AWS CloudTrail User Guide · API LookupEvents (docs.aws.amazon.com)",
        "scikit-learn : Isolation Forest · Random Forest · Average Precision · Common pitfalls",
        "MITRE ATT&CK Enterprise Matrix · SigmaHQ CloudTrail rules · Elastic detection rules",
        "Dépôt du projet : github.com/HamzaYazidi27/cloudtrail-sentinel",
        "Rapport complet : rapport/Rapport-final.docx · Preuves : evidence/recette/ · qa/verify.py",
    ], top=1.5, size=16)
    box = s.shapes.add_textbox(Inches(0.5), Inches(5.6), Inches(12.3), Inches(1.0))
    p = box.text_frame.paragraphs[0]
    p.text = "Merci de votre attention — Questions ?"
    p.font.size = Pt(26); p.font.bold = True; p.font.color.rgb = BLUE
    p.alignment = PP_ALIGN.CENTER

    prs.save(str(OUT))
    print(f"OK → {OUT} ({len(prs.slides)} slides)")


if __name__ == "__main__":
    main()
