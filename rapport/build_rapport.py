#!/usr/bin/env python3
"""Génère rapport/Rapport-final.docx à partir de rapport/Rapport-final.md.
Format : python-docx (pip install python-docx). Aucune dépendance externe.
"""
from __future__ import annotations

import re
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "Rapport-final.md"
OUT = ROOT / "Rapport-final.docx"

BLUE = RGBColor(0x1A, 0x73, 0xE8)
DARK = RGBColor(0x20, 0x21, 0x24)
GREY = RGBColor(0x5F, 0x63, 0x68)
GREEN = RGBColor(0x13, 0x73, 0x33)


def set_cell_shading(cell, hex_color: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    tc_pr.append(shd)


def add_page_number_footer(section) -> None:
    footer = section.footer
    p = footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run("EMSI · CloudTrail Sentinel — Rapport de projet · ")
    run.font.size = Pt(9)
    run.font.color.rgb = GREY
    run = p.add_run()
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    run._r.append(fld_begin)
    run._r.append(instr)
    run._r.append(fld_end)


def configure_styles(doc: Document) -> None:
    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(11)
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.15
    for name, size, color in [("Title", 20, DARK), ("Heading 1", 15, BLUE),
                              ("Heading 2", 13, BLUE), ("Heading 3", 12, DARK)]:
        st = styles[name]
        st.font.name = "Calibri"
        st.font.size = Pt(size)
        st.font.color.rgb = color
        st.font.bold = True


def parse_inline(text: str, paragraph) -> None:
    """Ajoute du texte avec **gras**, *italique* et `code` dans un paragraphe."""
    tokens = re.split(r"(\*\*.+?\*\*|\*[^*]+?\*|`[^`]+?`)", text)
    for tok in tokens:
        if not tok:
            continue
        if tok.startswith("**") and tok.endswith("**"):
            run = paragraph.add_run(tok[2:-2])
            run.bold = True
        elif tok.startswith("`") and tok.endswith("`"):
            run = paragraph.add_run(tok[1:-1])
            run.font.name = "Consolas"
            run.font.size = Pt(10)
        elif tok.startswith("*") and tok.endswith("*") and len(tok) > 2:
            run = paragraph.add_run(tok[1:-1])
            run.italic = True
        else:
            paragraph.add_run(tok)


def add_markdown_table(doc: Document, rows: list[list[str]]) -> None:
    if not rows:
        return
    header = rows[0]
    data = [r for r in rows[1:] if not all(set(c) <= set("-: ") for c in r)]
    table = doc.add_table(rows=1 + len(data), cols=len(header))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for j, cell_text in enumerate(header):
        cell = table.rows[0].cells[j]
        cell.text = ""
        p = cell.paragraphs[0]
        run = p.add_run(cell_text.replace("**", ""))
        run.bold = True
        run.font.size = Pt(9.5)
        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        set_cell_shading(cell, "1A73E8")
    for i, row in enumerate(data, start=1):
        for j, cell_text in enumerate(row[: len(header)]):
            cell = table.rows[i].cells[j]
            cell.text = ""
            p = cell.paragraphs[0]
            parse_inline(cell_text, p)
            for run in p.runs:
                run.font.size = Pt(9.5)
            if i % 2 == 0:
                set_cell_shading(cell, "F1F3F4")
    doc.add_paragraph()


def add_figure(doc: Document, rel_path: str, caption: str, width_cm: float = 15.0) -> None:
    # résoudre depuis rapport/
    candidates = [ROOT / rel_path, ROOT.parent / rel_path, ROOT / Path(rel_path).name]
    img = next((p for p in candidates if p.exists()), None)
    if img is None:
        p = doc.add_paragraph()
        p.add_run(f"[Image introuvable : {rel_path}]").italic = True
    else:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.add_run().add_picture(str(img), width=Cm(width_cm))
    cap = doc.add_paragraph()
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = cap.add_run(caption)
    run.italic = True
    run.font.size = Pt(9.5)
    run.font.color.rgb = GREY


def build() -> None:
    doc = Document()
    configure_styles(doc)
    section = doc.sections[0]
    section.top_margin = Cm(2.2)
    section.bottom_margin = Cm(2.0)
    section.left_margin = Cm(2.4)
    section.right_margin = Cm(2.2)
    add_page_number_footer(section)

    lines = SRC.read_text(encoding="utf-8").splitlines()

    # --- Page de garde ---
    logo = ROOT / "figures" / "logo-emsi.png"
    if logo.exists():
        p_logo = doc.add_paragraph()
        p_logo.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_logo.add_run().add_picture(str(logo), width=Cm(9.5))
    inst = doc.add_paragraph()
    inst.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = inst.add_run("ÉCOLE MAROCAINE DES SCIENCES DE L'INGÉNIEUR (EMSI)")
    r.bold = True
    r.font.size = Pt(13)
    r.font.color.rgb = GREEN
    r.font.name = "Calibri"

    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title.paragraph_format.space_before = Pt(18)
    run = title.add_run("RAPPORT DE PROJET DE CONTRÔLE CONTINU")
    run.bold = True
    run.font.size = Pt(22)
    run.font.color.rgb = BLUE

    sub = doc.add_paragraph()
    sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = sub.add_run("Intelligence Artificielle pour la Cybersécurité — 2026/2027")
    run.font.size = Pt(14)
    run.font.color.rgb = DARK

    doc.add_paragraph()
    for label, value in [
        ("Sujet :", "CloudTrail Sentinel — Analyse locale des journaux AWS CloudTrail,\ndétection par règles IAM et évaluation de modèles d'apprentissage automatique"),
        ("Réalisé par :", "Hamza Yazidi · Ayoub Ouijili"),
        ("Encadrant pédagogique :", "[Nom Prénom]"),
        ("Soutenu le :", "semaine du 21 décembre 2026"),
        ("Dépôt Git :", "https://github.com/HamzaYazidi27/cloudtrail-sentinel"),
        ("Année universitaire :", "2026 / 2027"),
    ]:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r1 = p.add_run(label + " ")
        r1.bold = True
        r1.font.size = Pt(12)
        r2 = p.add_run(value)
        r2.font.size = Pt(12)

    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    # --- Corps du markdown ---
    i = 0
    skip_front = True  # la page de garde est déjà écrite
    n = len(lines)
    while i < n:
        line = lines[i]

        # ignorer la page de garde du md (construite ci-dessus)
        if skip_front:
            if line.startswith("## Dédicace"):
                skip_front = False
            else:
                i += 1
                continue

        # chaque section liminaire sur sa page (façon template)
        if line.startswith("## ") and line[3:].strip() in ("Dédicace", "Remerciements", "Résumé", "Abstract",
                                                           "Liste des abréviations", "Liste des figures",
                                                           "Liste des tableaux", "Table des matières"):
            doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

        # images ![..](..)
        m = re.match(r"!\[(.*?)\]\((.*?)\)", line.strip())
        if m:
            # chercher le légende suivante "**Figure N — ...**" ou "Figure N —"
            caption = ""
            j = i + 1
            while j < n and not lines[j].strip():
                j += 1
            if j < n:
                cm = re.match(r"\*\*Figure (\d+) — (.*?)\*\*", lines[j].strip())
                if cm:
                    caption = f"Figure {cm.group(1)} — {cm.group(2)}"
                    i = j
                else:
                    caption = m.group(1)
            else:
                caption = m.group(1)
            add_figure(doc, m.group(2), caption)
            i += 1
            continue

        # tableaux markdown
        if line.strip().startswith("|") and i + 1 < n and re.match(r"^\s*\|[\s:|-]+\|\s*$", lines[i + 1]):
            rows = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            add_markdown_table(doc, rows)
            continue

        # titres
        if line.startswith("# "):
            h = doc.add_heading(line[2:].strip(), level=0)
            h.alignment = WD_ALIGN_PARAGRAPH.CENTER
        elif line.startswith("## "):
            doc.add_heading(line[3:].strip(), level=1)
        elif line.startswith("### "):
            doc.add_heading(line[4:].strip(), level=2)
        elif line.startswith("#### "):
            doc.add_heading(line[5:].strip(), level=3)
        elif line.strip() == "---":
            i += 1
            continue
        # code block
        elif line.strip().startswith("```"):
            i += 1
            buf = []
            while i < n and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            p = doc.add_paragraph()
            run = p.add_run("\n".join(buf))
            run.font.name = "Consolas"
            run.font.size = Pt(9.5)
            p.paragraph_format.left_indent = Cm(1.0)
            p.paragraph_format.space_before = Pt(6)
            p.paragraph_format.space_after = Pt(6)
            continue
        # blockquote
        elif line.startswith("> "):
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(1.2)
            run = p.add_run(line[2:].strip())
            run.italic = True
            run.font.color.rgb = GREY
        # liste à puces
        elif re.match(r"^[-*] ", line.strip()):
            p = doc.add_paragraph(style="List Bullet")
            parse_inline(line.strip()[2:], p)
        # liste numérotée
        elif re.match(r"^\d+\. ", line.strip()):
            p = doc.add_paragraph(style="List Number")
            parse_inline(re.sub(r"^\d+\. ", "", line.strip()), p)
        # texte courant
        elif line.strip():
            p = doc.add_paragraph()
            parse_inline(line.strip(), p)
        i += 1

    # --- Note de contribution (fin) ---
    doc.add_paragraph()
    note = doc.add_paragraph()
    run = note.add_run(
        "Note : compléter la page de garde (noms), la répartition des contributions "
        "et vérifier les numéros de figure/page avant impression."
    )
    run.italic = True
    run.font.size = Pt(9)
    run.font.color.rgb = GREY

    doc.save(str(OUT))
    print(f"OK → {OUT}")


if __name__ == "__main__":
    build()
