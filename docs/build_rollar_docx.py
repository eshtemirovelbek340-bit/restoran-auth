"""docs/ROLLAR_VA_HUQUQLAR.md -> docs/ROLLAR_VA_HUQUQLAR.docx  (build_docx.py uslubida)

Ishga tushirish:  python docs/build_rollar_docx.py
"""
from docx.enum.text import WD_BREAK

import build_docx as b

b.MD = b.ROOT / "docs" / "ROLLAR_VA_HUQUQLAR.md"
b.OUT = b.ROOT / "docs" / "ROLLAR_VA_HUQUQLAR.docx"
b.CODE_FRAGMENTS = []


def title_page(doc):
    b.centered(doc, "Restoran buyurtma tizimi (20-variant)", 13, False, 6)
    b.centered(doc, "Rollar va huquqlar", 20, True, 4, b.ACCENT)
    b.centered(doc, f"{b.STUDENT} · {b.GROUP}", 12, False, 14)


b.title_page = title_page

if __name__ == "__main__":
    b.build()
