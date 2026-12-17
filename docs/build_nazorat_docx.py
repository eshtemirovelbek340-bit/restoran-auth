"""docs/NAZORAT_SAVOLLARI.md -> docs/NAZORAT_SAVOLLARI.docx  (build_docx.py uslubida)

Ishga tushirish:  python docs/build_nazorat_docx.py
"""
from docx.enum.text import WD_BREAK
from docx.shared import Cm

import build_docx as b

b.MD = b.ROOT / "docs" / "NAZORAT_SAVOLLARI.md"
b.OUT = b.ROOT / "docs" / "NAZORAT_SAVOLLARI.docx"
b.CODE_FRAGMENTS = []


def title_page(doc):
    b.centered(doc, "MIRZO ULUG'BEK NOMIDAGI O'ZBEKISTON MILLIY UNIVERSITETI", 13, True)
    b.centered(doc, "Axborot xavfsizligi kafedrasi", 13, False, 18)
    b.centered(doc, "«Foydalanishlarni boshqarish» fani", 14)
    b.centered(doc, "Himoya uchun nazorat savollariga javoblar", 18, True, 4, b.ACCENT)
    b.centered(doc, f"20-variant · Restoran buyurtma tizimi · {b.STUDENT} · {b.GROUP}", 12, False, 12)
    p = doc.add_paragraph()
    p.paragraph_format.first_line_indent = Cm(0)
    b.add_field(p, 'TOC \\o "2-3" \\h \\z \\u',
                "Mundarija Word'da hujjat ochilganda yangilanadi (F9).")
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


b.title_page = title_page

if __name__ == "__main__":
    b.build()
