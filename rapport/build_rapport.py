#!/usr/bin/env python3
"""Génère rapport/Rapport-final.docx à partir de rapport/Rapport-final.md.
Structure calquée sur le rapport de référence (M. Afouaar) :
page de garde, Dédicace, Remerciements, Résumé, Abstract, listes, table des
matières, introduction, 4 chapitres, conclusion, annexe, référence.
Numérotation romaine (III→) pour les liminaires, arabe (1→) pour le corps,
en-tête courant « Chapitre N : titre ».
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
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

FRONT_TITLES = ("Dédicace", "Remerciements", "Résumé", "Abstract",
                "Liste des abréviations", "Liste des figures",
                "Liste des tableaux", "Table des matières")


def set_cell_shading(cell, hex_color: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    tc_pr.append(shd)


def add_page_number_run(paragraph, prefix: str = "") -> None:
    if prefix:
        r = paragraph.add_run(prefix)
        r.font.size = Pt(9)
        r.font.color.rgb = GREY
    run = paragraph.add_run()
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


def set_page_numbering(section, fmt: str, start: int) -> None:
    """fmt: 'upperRoman' ou 'decimal'."""
    sect_pr = section._sectPr
    for old in sect_pr.findall(qn("w:pgNumType")):
        sect_pr.remove(old)
    pg = OxmlElement("w:pgNumType")
    pg.set(qn("w:fmt"), fmt)
    pg.set(qn("w:start"), str(start))
    sect_pr.append(pg)


def style_footer(section) -> None:
    footer = section.footer
    footer.is_linked_to_previous = False
    p = footer.paragraphs[0]
    p.clear() if hasattr(p, "clear") else None
    for r in list(p.runs):
        r._r.getparent().remove(r._r)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_page_number_run(p)


def style_header(section, text: str) -> None:
    header = section.header
    header.is_linked_to_previous = False
    p = header.paragraphs[0]
    for r in list(p.runs):
        r._r.getparent().remove(r._r)
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = p.add_run(text)
    run.font.size = Pt(9)
    run.font.color.rgb = GREY
    run.italic = True


def configure_styles(doc: Document) -> None:
    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(11)
    normal.paragraph_format.space_after = Pt(5)
    normal.paragraph_format.line_spacing = 1.1
    for name, size, color in [("Title", 20, DARK), ("Heading 1", 15, BLUE),
                              ("Heading 2", 13, BLUE), ("Heading 3", 12, DARK)]:
        st = styles[name]
        st.font.name = "Calibri"
        st.font.size = Pt(size)
        st.font.color.rgb = color
        st.font.bold = True


def parse_inline(text: str, paragraph) -> None:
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
        run.font.color.rgb = WHITE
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


def add_figure(doc: Document, rel_path: str, caption: str, width_cm: float = 13.0) -> None:
    candidates = [ROOT / rel_path, ROOT.parent / rel_path, ROOT / Path(rel_path).name]
    img = next((p for p in candidates if p.exists()), None)
    name = Path(rel_path).name
    if "uml" in name:
        width_cm = 10.5
    if "activite" in name:
        width_cm = 8.5
    elif "gantt" in name or "architecture" in name:
        width_cm = 12.5
    elif "courbes" in name:
        width_cm = 13.0
    elif name.endswith(".png") and ("tableau" in name or "modeles" in name):
        width_cm = 12.0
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


def build_cover(doc: Document) -> None:
    logo = ROOT / "figures" / "logo-emsi.png"
    if logo.exists():
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.add_run().add_picture(str(logo), width=Cm(11))

    t = doc.add_paragraph()
    t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    t.paragraph_format.space_before = Pt(14)
    r = t.add_run("RAPPORT DE PROJET DE FIN D'ÉTUDES")
    r.bold = True
    r.font.size = Pt(22)
    r.font.color.rgb = DARK

    sub = doc.add_paragraph()
    sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = sub.add_run("Intelligence Artificielle pour la Cybersécurité — Contrôle continu")
    r.font.size = Pt(13)
    r.font.color.rgb = GREY

    doc.add_paragraph()
    blocks = [
        ("Sujet :", "CloudTrail Sentinel — Analyse locale des journaux AWS CloudTrail,\n"
                    "détection par règles IAM et évaluation de modèles d'apprentissage automatique"),
        ("Réalisé par :", "Hamza Yazidi\nAyoub Ouijili"),
        ("Tuteurs :", "Encadrant pédagogique : [Nom Prénom]"),
        ("Soutenu le :", "Semaine du 21 / 12 / 2026"),
        ("Dépôt Git :", "https://github.com/HamzaYazidi27/cloudtrail-sentinel"),
        ("Année universitaire :", "2026 / 2027"),
    ]
    for label, value in blocks:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(10)
        r1 = p.add_run(label + "\n")
        r1.bold = True
        r1.font.size = Pt(12)
        r2 = p.add_run(value)
        r2.font.size = Pt(12)


def build() -> None:
    doc = Document()
    configure_styles(doc)

    # --- Section 0 : page de garde (sans numérotation) ---
    cover = doc.sections[0]
    cover.top_margin = Cm(2.0)
    cover.bottom_margin = Cm(1.8)
    cover.left_margin = Cm(2.5)
    cover.right_margin = Cm(2.3)
    build_cover(doc)

    # --- Section 1 : liminaires (romain à partir de III, comme la référence) ---
    front = doc.add_section(WD_SECTION.NEW_PAGE)
    front.top_margin = Cm(2.2); front.bottom_margin = Cm(2.0)
    front.left_margin = Cm(2.4); front.right_margin = Cm(2.2)
    set_page_numbering(front, "upperRoman", 3)
    style_footer(front)
    front.header.is_linked_to_previous = False

    lines = SRC.read_text(encoding="utf-8").splitlines()
    i = 0
    n = len(lines)
    body_started = False
    current_header = ""

    while i < n:
        line = lines[i]

        # ignorer la page de garde du md
        if not body_started and not re.match(r"^## ", line):
            i += 1
            continue

        # images ![..](..)
        m = re.match(r"!\[(.*?)\]\((.*?)\)", line.strip())
        if m:
            caption = m.group(1)
            j = i + 1
            while j < n and not lines[j].strip():
                j += 1
            if j < n:
                cm = re.match(r"\*\*(Figure \d+ ?: ?.*?)\*\*", lines[j].strip())
                if cm:
                    caption = cm.group(1)
                    i = j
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
        if line.startswith("## "):
            title = line[3:].strip()
            if title in FRONT_TITLES:
                doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
                h = doc.add_heading(title, level=1)
                h.alignment = WD_ALIGN_PARAGRAPH.CENTER
            elif title == "Introduction générale":
                # début du corps : section arabe à partir de 1
                body = doc.add_section(WD_SECTION.NEW_PAGE)
                body.top_margin = Cm(2.2); body.bottom_margin = Cm(2.0)
                body.left_margin = Cm(2.4); body.right_margin = Cm(2.2)
                set_page_numbering(body, "decimal", 1)
                style_footer(body)
                style_header(body, "Introduction générale")
                current_header = "Introduction générale"
                body_started = True
                h = doc.add_heading(title, level=1)
            elif title.startswith("Chapitre "):
                # nouvelle section + en-tête courant
                sec = doc.add_section(WD_SECTION.NEW_PAGE)
                sec.top_margin = Cm(2.2); sec.bottom_margin = Cm(2.0)
                sec.left_margin = Cm(2.4); sec.right_margin = Cm(2.2)
                # la numérotation continue (pas de pgNumType)
                style_footer(sec)
                hdr = title.replace(" : ", " : ")
                style_header(sec, hdr)
                current_header = hdr
                h = doc.add_heading(title, level=1)
            else:
                # Conclusion générale et perspectives / Annexe / Référence
                if body_started and title in ("Conclusion générale et perspectives", "Annexe", "Référence"):
                    sec = doc.add_section(WD_SECTION.NEW_PAGE)
                    sec.top_margin = Cm(2.2); sec.bottom_margin = Cm(2.0)
                    sec.left_margin = Cm(2.4); sec.right_margin = Cm(2.2)
                    style_footer(sec)
                    style_header(sec, title)
                    current_header = title
                else:
                    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
                h = doc.add_heading(title, level=1)
                if title in ("Conclusion générale et perspectives", "Annexe", "Référence"):
                    h.alignment = WD_ALIGN_PARAGRAPH.CENTER
            body_started = True if title in FRONT_TITLES else body_started
        elif line.startswith("### "):
            doc.add_heading(line[4:].strip(), level=2)
        elif line.startswith("#### "):
            doc.add_heading(line[5:].strip(), level=3)
        elif line.strip() == "---":
            i += 1
            continue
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
            continue
        elif line.startswith("> "):
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(1.2)
            run = p.add_run(line[2:].strip())
            run.italic = True
            run.font.color.rgb = GREY
        elif re.match(r"^[-*] ", line.strip()):
            p = doc.add_paragraph(style="List Bullet")
            parse_inline(line.strip()[2:], p)
        elif re.match(r"^\d+\. ", line.strip()):
            p = doc.add_paragraph(style="List Number")
            parse_inline(re.sub(r"^\d+\. ", "", line.strip()), p)
        elif line.strip():
            p = doc.add_paragraph()
            parse_inline(line.strip(), p)
        i += 1

    doc.save(str(OUT))
    print(f"OK → {OUT}")


if __name__ == "__main__":
    build()
