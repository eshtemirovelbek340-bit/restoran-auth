"""docs/HISOBOT.md -> docs/HISOBOT.docx

Ishga tushirish:  python docs/build_docx.py
Talab: pip install python-docx. Diagrammalar docs/img/d1.png, d2.png, d3.png
(Mermaid bloklari tartibida).
"""
import ast
import re
from pathlib import Path

from docx import Document
from docx.enum.section import WD_ORIENT
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
MD = ROOT / "docs" / "HISOBOT.md"
OUT = ROOT / "docs" / "HISOBOT.docx"
IMG = ROOT / "docs" / "img"

FONT = "Times New Roman"
MONO = "Consolas"
ACCENT = RGBColor(0xB4, 0x47, 0x1F)

STUDENT = "Eshtemirov Elbek Akbar o'g'li"
GROUP = "AMIT-KUN-AX-UZ-2402"
TEACHER = "katta o'qituvchi O.N. Bozorov"

# Hisobotga kiritiladigan haqiqiy kod fragmentlari: (sarlavha, fayl, funksiya)
CODE_FRAGMENTS = [
    ("Parolni Argon2id bilan xeshlash va tekshirish (A2)", "restoran/security.py", ["hash_password", "verify_password"]),
    ("Google id_token'ni server tomonida tekshirish (A5)", "restoran/google_oauth.py", ["verify_id_token"]),
    ("PKCE juftligi va state solishtirish (A4, A6)", "restoran/google_oauth.py", ["new_pkce_pair", "state_matches"]),
    ("Kirishdan keyin sessiya ID'ni yangilash (B2)", "restoran/sessions.py", ["rotate_session"]),
    ("Avtorizatsiya middleware'i: deny by default (C2)", "restoran/authz.py", ["enforce_access"]),
    ("Obyekt darajasidagi tekshiruv va ABAC qoidasi (C3, C4)", "restoran/authz.py", ["can_view_order", "can_modify_order"]),
    ("Chegirmani menejer PIN kodi bilan tasdiqlash (variant vazifasi)", "restoran/orders.py", ["apply_discount"]),
]


# ---------------------------------------------------------------------------
# Yordamchilar
# ---------------------------------------------------------------------------
def set_cell_bg(cell, hex_color):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    tc_pr.append(shd)


def set_par_bg(paragraph, hex_color):
    p_pr = paragraph._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    p_pr.append(shd)


def add_field(paragraph, instr, placeholder=""):
    """Word maydoni (PAGE, TOC). placeholder - yangilanguncha ko'rinadigan matn."""
    def fld(kind):
        el = OxmlElement("w:fldChar")
        el.set(qn("w:fldCharType"), kind)
        return el

    r1 = paragraph.add_run()
    r1._r.append(fld("begin"))
    r2 = paragraph.add_run()
    it = OxmlElement("w:instrText")
    it.set(qn("xml:space"), "preserve")
    it.text = f" {instr} "
    r2._r.append(it)
    r3 = paragraph.add_run()
    r3._r.append(fld("separate"))
    paragraph.add_run(placeholder)
    r5 = paragraph.add_run()
    r5._r.append(fld("end"))


def add_inline(paragraph, text, size=None):
    """**qalin**, `kod`, *kursiv* belgilarini Word formatiga o'tkazadi."""
    tokens = re.split(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)", text)
    for tok in tokens:
        if not tok:
            continue
        if tok.startswith("**") and tok.endswith("**"):
            r = paragraph.add_run(tok[2:-2])
            r.bold = True
        elif tok.startswith("`") and tok.endswith("`"):
            r = paragraph.add_run(tok[1:-1])
            r.font.name = MONO
            r.font.size = Pt((size or 14) - 2)
        elif tok.startswith("*") and tok.endswith("*") and len(tok) > 2:
            r = paragraph.add_run(tok[1:-1])
            r.italic = True
        else:
            r = paragraph.add_run(tok)
        if size and not (tok.startswith("`") and tok.endswith("`")):
            r.font.size = Pt(size)


def code_block(doc, code, size=9):
    for line in code.rstrip("\n").split("\n"):
        p = doc.add_paragraph(style="Code")
        p.add_run(line if line else " ")
        set_par_bg(p, "F4F1EC")
    doc.add_paragraph()


def extract_functions(path, names):
    src = (ROOT / path).read_text(encoding="utf-8")
    tree = ast.parse(src)
    lines = src.split("\n")
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in names:
            start = min([d.lineno for d in node.decorator_list] + [node.lineno]) - 1
            out.append((names.index(node.name), "\n".join(lines[start:node.end_lineno])))
    return "\n\n".join(code for _, code in sorted(out))


def add_table(doc, rows):
    header, body = rows[0], rows[1:]
    table = doc.add_table(rows=1, cols=len(header))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(header):
        cell = table.rows[0].cells[i]
        cell.text = ""
        add_inline(cell.paragraphs[0], h.strip(), size=11)
        for r in cell.paragraphs[0].runs:
            r.bold = True
        set_cell_bg(cell, "F1E3D8")
    for row in body:
        cells = table.add_row().cells
        for i, val in enumerate(row[:len(header)]):
            cells[i].text = ""
            add_inline(cells[i].paragraphs[0], val.strip(), size=11)
            if val.strip() in ("✔", "✔ (ABAC)", ""):
                cells[i].paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
    for row in table.rows:
        for c in row.cells:
            for p in c.paragraphs:
                p.paragraph_format.space_after = Pt(0)
                p.paragraph_format.line_spacing = 1.0
                p.paragraph_format.first_line_indent = Cm(0)
    doc.add_paragraph()


# ---------------------------------------------------------------------------
# Hujjat
# ---------------------------------------------------------------------------
def setup(doc):
    sec = doc.sections[0]
    sec.orientation = WD_ORIENT.PORTRAIT
    sec.page_width, sec.page_height = Cm(21), Cm(29.7)
    sec.left_margin, sec.right_margin = Cm(3), Cm(1.5)
    sec.top_margin, sec.bottom_margin = Cm(2), Cm(2)

    normal = doc.styles["Normal"]
    normal.font.name = FONT
    normal.font.size = Pt(14)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
    pf = normal.paragraph_format
    pf.line_spacing = 1.5
    pf.space_after = Pt(4)
    pf.first_line_indent = Cm(1.25)

    for lvl, size in ((1, 16), (2, 14), (3, 14)):
        st = doc.styles[f"Heading {lvl}"]
        st.font.name = FONT
        st.font.size = Pt(size)
        st.font.bold = True
        st.font.color.rgb = RGBColor(0, 0, 0)
        rf = st.element.rPr.rFonts
        for a in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
            if rf.get(qn(a)) is not None:
                del rf.attrib[qn(a)]
        for a in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
            rf.set(qn(a), FONT)
        st.paragraph_format.space_before = Pt(12)
        st.paragraph_format.space_after = Pt(6)
        st.paragraph_format.first_line_indent = Cm(0)
        st.paragraph_format.keep_with_next = True

    code = doc.styles.add_style("Code", 1)
    code.font.name = MONO
    code.font.size = Pt(8.5)
    code.element.rPr.rFonts.set(qn("w:eastAsia"), MONO)
    cpf = code.paragraph_format
    cpf.line_spacing = 1.0
    cpf.space_after = Pt(0)
    cpf.space_before = Pt(0)
    cpf.first_line_indent = Cm(0)

    for name in ("List Bullet", "List Number"):
        doc.styles[name].font.name = FONT
        doc.styles[name].font.size = Pt(14)
        doc.styles[name].paragraph_format.first_line_indent = Cm(0)

    # Sahifa raqami (pastda, markazda)
    fp = sec.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_field(fp, "PAGE")
    sec.different_first_page_header_footer = True

    # Word ochilganda maydonlarni (mundarija) yangilashni taklif qiladi
    settings = doc.settings.element
    upd = OxmlElement("w:updateFields")
    upd.set(qn("w:val"), "true")
    settings.append(upd)


def centered(doc, text, size=14, bold=False, space_after=0, color=None):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.first_line_indent = Cm(0)
    p.paragraph_format.space_after = Pt(space_after)
    r = p.add_run(text)
    r.bold = bold
    r.font.size = Pt(size)
    if color:
        r.font.color.rgb = color
    return p


def title_page(doc):
    centered(doc, "O'ZBEKISTON RESPUBLIKASI OLIY TA'LIM, FAN VA INNOVATSIYALAR VAZIRLIGI", 12, True)
    centered(doc, "MIRZO ULUG'BEK NOMIDAGI O'ZBEKISTON MILLIY UNIVERSITETI", 14, True, 4)
    centered(doc, "Axborot xavfsizligi kafedrasi", 14, False, 60)
    centered(doc, "«Foydalanishlarni boshqarish» fanidan", 14)
    centered(doc, "INDIVIDUAL LOYIHA", 22, True, 6, ACCENT)
    centered(doc, "HISOBOTI", 22, True, 24, ACCENT)
    centered(doc, "Mavzu: «Restoran buyurtma tizimi»da autentifikatsiya", 15, True)
    centered(doc, "va avtorizatsiya mexanizmlarini amalga oshirish", 15, True, 6)
    centered(doc, "20-variant", 14, False, 60)

    t = doc.add_table(rows=3, cols=2)
    t.alignment = WD_TABLE_ALIGNMENT.RIGHT
    for i, (k, v) in enumerate((("Bajardi:", STUDENT), ("Guruh:", GROUP), ("Qabul qildi:", TEACHER))):
        t.cell(i, 0).text, t.cell(i, 1).text = k, v
        t.cell(i, 0).paragraphs[0].runs[0].bold = True
        for c in t.rows[i].cells:
            c.paragraphs[0].paragraph_format.first_line_indent = Cm(0)
    t.columns[0].width = Cm(3.5)
    for c in t.columns[0].cells:
        c.width = Cm(3.5)
    for c in t.columns[1].cells:
        c.width = Cm(8)

    p = centered(doc, "Toshkent — 2026", 14, True)
    p.paragraph_format.space_before = Pt(50)
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    h = doc.add_paragraph()
    h.alignment = WD_ALIGN_PARAGRAPH.CENTER
    h.paragraph_format.first_line_indent = Cm(0)
    r = h.add_run("MUNDARIJA")
    r.bold = True
    toc = doc.add_paragraph()
    toc.paragraph_format.first_line_indent = Cm(0)
    add_field(toc, 'TOC \\o "1-3" \\h \\z \\u',
              "Mundarija Word'da hujjat ochilganda yangilanadi (yoki: o'ng tugma → «Maydonni yangilash», F9).")
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


def code_fragments_section(doc):
    doc.add_heading("6.1. Kod fragmentlari", level=3)
    p = doc.add_paragraph()
    add_inline(p, "Quyida loyihadagi asosiy xavfsizlik mexanizmlarining haqiqiy kodi keltirilgan "
                  "(fayllardan avtomatik olingan).")
    for i, (title, path, names) in enumerate(CODE_FRAGMENTS, 1):
        cap = doc.add_paragraph()
        cap.paragraph_format.first_line_indent = Cm(0)
        cap.paragraph_format.keep_with_next = True
        r = cap.add_run(f"Listing 6.{i}. {title} — ")
        r.bold = True
        r.font.size = Pt(12)
        r2 = cap.add_run(path)
        r2.font.name = MONO
        r2.font.size = Pt(11)
        code_block(doc, extract_functions(path, names))


def build():
    md = MD.read_text(encoding="utf-8").split("\n")
    doc = Document()
    setup(doc)
    title_page(doc)

    img_no = 0          # barcha rasmlar uchun umumiy raqam
    mermaid_no = 0      # docs/img/d<N>.png
    figure_titles = ["Parol bilan kirish va 2FA oqimi", "Google OAuth 2.0 + PKCE oqimi",
                     "Ma'lumotlar bazasi ER diagrammasi"]
    i = 0
    first_h2 = True
    while i < len(md):
        line = md[i]
        s = line.strip()
        if s.startswith("# "):                          # sarlavha titulda bor
            i += 1
            continue
        if s.startswith("**Fan:**") or s == "---":
            i += 1
            continue
        if s.startswith("## "):
            if s.startswith("## 7.") and CODE_FRAGMENTS:
                code_fragments_section(doc)
            if not first_h2 and (s.startswith("## 4.") or s.startswith("## 7.") or s.startswith("## Ilova")):
                doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
            first_h2 = False
            doc.add_heading(s[3:], level=2)
        elif s.startswith("### "):
            doc.add_heading(s[4:], level=3)
        elif s.startswith("```"):
            lang = s[3:].strip()
            j = i + 1
            block = []
            while j < len(md) and not md[j].strip().startswith("```"):
                block.append(md[j])
                j += 1
            if lang == "mermaid":
                img_no += 1
                mermaid_no += 1
                p = doc.add_paragraph()
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                p.paragraph_format.first_line_indent = Cm(0)
                p.add_run().add_picture(str(IMG / f"d{mermaid_no}.png"), width=Cm(15.5))
                cap = centered(doc, f"{img_no}-rasm. {figure_titles[mermaid_no - 1]}", 12, False, 8)
                cap.runs[0].italic = True
            else:
                code_block(doc, "\n".join(block))
            i = j + 1
            continue
        elif s.startswith("!["):                       # skrinshot: ![izoh](yo'l)
            m = re.match(r"!\[(.*)\]\((.*)\)", s)
            path = MD.parent / m.group(2)
            img_no += 1
            from PIL import Image
            w, h = Image.open(path).size
            width = 16.0 if w / h > 1.6 else 14.5
            if h / w * width > 19.5:                   # baland rasm bir betga sig'sin
                width = 19.5 * w / h
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.first_line_indent = Cm(0)
            p.paragraph_format.keep_with_next = True
            p.paragraph_format.space_before = Pt(6)
            p.add_run().add_picture(str(path), width=Cm(width))
            cap = centered(doc, f"{img_no}-rasm. {m.group(1)}", 12, False, 10)
            cap.runs[0].italic = True
        elif s.startswith("|"):
            rows = []
            while i < len(md) and md[i].strip().startswith("|"):
                cells = [c for c in md[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r"\s*:?-+:?\s*", c) for c in cells):
                    rows.append(cells)
                i += 1
            add_table(doc, rows)
            continue
        elif re.match(r"^- ", s):
            p = doc.add_paragraph(style="List Bullet")
            add_inline(p, s[2:])
        elif re.match(r"^\d+\. ", s):
            num, rest = s.split(". ", 1)
            p = doc.add_paragraph()
            p.paragraph_format.first_line_indent = Cm(0)
            p.paragraph_format.left_indent = Cm(1.25)
            add_inline(p, f"{num}) {rest}")
        elif s:
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            add_inline(p, s)
        i += 1

    doc.save(OUT)
    print(f"Saqlandi: {OUT}")


if __name__ == "__main__":
    build()
