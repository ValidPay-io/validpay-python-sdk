"""Stamps ordinary pages with whichever kit PYTHONPATH names, one file each."""
import io
import sys
from pathlib import Path

from reportlab.pdfgen import canvas

import validpay
from validpay import QrPlacement, embed_qr

SIZES = {"letter": (612, 792), "a4": (595.28, 841.89), "wide": (1190.55, 841.89), "check": (432, 198)}


def pdf(size, pages=1, crop=False):
    out = io.BytesIO()
    c = canvas.Canvas(out, pagesize=size, invariant=1)
    for number in range(pages):
        if crop:
            c.setCropBox((0, 0, *size))
        c.drawString(30, 30, f"page {number + 1}")
        c.rect(10, 100, 50, 50, fill=1)
        c.showPage()
    c.save()
    return out.getvalue()


to = Path(sys.argv[1])
print(Path(validpay.__file__).resolve())
for name, size in SIZES.items():
    for pages, crop in ((1, False), (3, False), (1, True)):
        for anchor in ("top-left", "top-right", "bottom-left", "bottom-right"):
            for inset, width in ((36, 90), (18.5, 72.25)):
                placement = QrPlacement(page=pages, anchor=anchor, x=inset, y=inset, width=width)
                made = embed_qr(pdf(size, pages, crop), "vp_0123456789abcdefghij", "B" * 43 + "=", placement, qr_mac="AbCdEfGh1234")
                (to / f"{name}-{pages}-{crop}-{anchor}-{width}.pdf").write_bytes(made)
