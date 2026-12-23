"""The one line under every QR the kit stamps: "verify.keyhalve.com".

The same text, size and place as on the website and in the Node SDK; the QR
itself is not touched by it. The drawing tests need the optional PDF extras.
"""

import hashlib
import importlib.util
import io

import pytest

from validpay import QrPlacement, resolve_qr_rect
from validpay._qr_caption import QR_CAPTION, QR_CAPTION_GAP, place_qr_caption, qr_caption_size

W, H = 612.0, 792.0  # US Letter, points
CAPTION = "verify.keyhalve.com"
WIDTH, ASCENT, DESCENT = 8.78, 0.718, 0.207  # Helvetica's, per point of size

pdf_only = pytest.mark.skipif(
    any(importlib.util.find_spec(m) is None for m in ("qrcode", "reportlab", "pypdf", "PIL")),
    reason="validpay[pdf] extras not installed",
)


# ── the rule ────────────────────────────────────────────────────────────────

def test_fixed_text_and_size():
    assert QR_CAPTION == CAPTION
    sizes = {24: 6, 54: 6, 72: 6, 90: 7.2, 90.625: 7.3, 108: 8.6, 115.2: 9.2, 144: 11.5}
    assert {qr: qr_caption_size(qr) for qr in sizes} == sizes


@pytest.mark.parametrize(
    ("page", "qr", "spot"),
    [  # worked out by the Node SDK's placeQrCaption (src/qrCaption.ts)
        ((612, 792), (486, 666, 90), (499.392, 765.2, "under")),
        ((612, 792), (60, 660, 72), (69.66, 740, "under")),
        ((612, 792), (100, 692, 100), (114.88, 688.344, "over")),
        ((612, 792), (0, 716, 36), (2, 760, "under")),
        ((612, 792), (576, 716, 36), (557.32, 760, "under")),
        ((792, 612), (300, 200, 144), (321.515, 357.5, "under")),
        ((300, 80), (120, 20, 54), (120.66, 16.758, "over")),
        ((104, 104), (2, 2, 100), None),
        ((60, 60), (3, 3, 54), None),
        ((100, 400), (0, 360, 40), (2, 356.758, "over")),
    ],
)
def test_the_same_spots_as_the_node_sdk(page, qr, spot):
    left, top, side = qr
    s = qr_caption_size(side)
    got = place_qr_caption(
        *page, left=left, top=top, qr_size=side, font_size=s,
        width=WIDTH * s, ascent=ASCENT * s, descent=DESCENT * s,
    )
    if spot is None:
        assert got is None
    else:
        assert (got.x, got.baseline) == pytest.approx(spot[:2], abs=1e-3)
        assert got.where == spot[2]


def test_prefer_over_puts_the_line_above_when_it_fits():
    """Dec 22, "caption strip clear": prefer="over" (a stamper chose the QR's
    spot and the page's ink fills the strip under it) puts the line above the
    QR when it fits there; under the QR otherwise; the default is as before."""
    m = dict(width=WIDTH * 6, ascent=ASCENT * 6, descent=DESCENT * 6)
    # A top corner (18 from the top, 72 wide): room both under and over.
    under = place_qr_caption(W, H, left=522, top=18, qr_size=72, font_size=6, **m)
    over = place_qr_caption(W, H, left=522, top=18, qr_size=72, font_size=6, prefer="over", **m)
    assert under.where == "under" and under.baseline == pytest.approx(18 + 72 + QR_CAPTION_GAP + 6)
    assert over.where == "over" and over.baseline == pytest.approx(18 - QR_CAPTION_GAP - DESCENT * 6)
    assert over.x == under.x
    # No room above (the QR at the very top): "over" falls back to under.
    top = place_qr_caption(W, H, left=522, top=0, qr_size=72, font_size=6, prefer="over", **m)
    assert top.where == "under"


def test_every_spot_on_every_page():
    """Whole on the page, never over the QR, under it whenever it fits."""
    failures, seen = [], {"under": 0, "over": 0, None: 0}
    gap, eps = QR_CAPTION_GAP, 1e-9
    for w, h in [(612, 792), (792, 612), (300, 80), (100, 400), (60, 60), (56, 300)]:
        for side in [24, 36, 54, 72, 108, 144]:
            if side > w or side > h:
                continue
            s = qr_caption_size(side)
            width, ascent, descent = WIDTH * s, ASCENT * s, DESCENT * s
            for i in range(21):
                for j in range(21):
                    left, top = i / 20 * (w - side), j / 20 * (h - side)
                    at = f"{w}x{h}, QR {side} at {left:.1f},{top:.1f}"
                    spot = place_qr_caption(
                        w, h, left=left, top=top, qr_size=side, font_size=s,
                        width=width, ascent=ascent, descent=descent,
                    )
                    seen[spot and spot.where] += 1
                    under = top + side + gap + s + descent <= h - gap
                    above = top - gap - descent - ascent >= gap
                    if spot is None:
                        if width <= w - 2 * gap and (under or above):
                            failures.append(f"{at}: left out though it fits")
                        continue
                    if spot.where != ("under" if under else "over"):
                        failures.append(f"{at}: {spot.where}")
                    if not (
                        spot.x >= gap - eps
                        and spot.x + width <= w - gap + eps
                        and spot.baseline - ascent >= gap - eps
                        and spot.baseline + descent <= h - gap + eps
                    ):
                        failures.append(f"{at}: not whole on the page")
                    if (
                        spot.baseline + descent > top - gap + eps
                        and spot.baseline - ascent < top + side
                    ):
                        failures.append(f"{at}: over the QR")
    assert failures[:20] == []
    assert all(seen.values()), seen  # the grid reaches all three outcomes


# ── embed_qr draws it ───────────────────────────────────────────────────────

def _blank_pdf(size=(W, H), pages=1) -> bytes:
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=size)
    for _ in range(pages):
        c.showPage()
    c.save()
    return buf.getvalue()


def _stamp(placement, size=(W, H), pages=1, **kw) -> bytes:
    from validpay import embed_qr

    return embed_qr(_blank_pdf(size, pages), "vp_0123456789abcdefghij", "B" * 43 + "=",
                    placement, qr_mac="AbCdEfGh1234", **kw)


def _lines(pdf: bytes, page: int = 0):
    """The page's text: (text, x, y, size, font)."""
    from pypdf import PdfReader

    out = []

    def visit(text, _cm, tm, font, size):
        if text.strip():
            out.append((text.strip(), tm[4], tm[5], size, font["/BaseFont"]))

    PdfReader(io.BytesIO(pdf)).pages[page].extract_text(visitor_text=visit)
    return out


def _check_line(pdf, placement, size=(W, H), page=0):
    """The line is there once, where the rule puts it; returns "under"/"over"."""
    w, h = size
    rect = resolve_qr_rect(placement, w, h)
    [(text, x, y, font_size, font)] = _lines(pdf, page)
    assert text == CAPTION
    assert font == "/Helvetica"
    assert font_size == pytest.approx(max(6, rect.size * 0.08), abs=0.05)
    width, ascent, descent = WIDTH * font_size, ASCENT * font_size, DESCENT * font_size
    centred = rect.x + (rect.size - width) / 2
    assert x == pytest.approx(min(max(centred, 2), w - 2 - width), abs=0.01)
    if y < rect.y:
        assert y == pytest.approx(rect.y - 2 - font_size, abs=0.01)
        assert y + ascent <= rect.y and y - descent >= 0
        return "under"
    assert y == pytest.approx(rect.y + rect.size + 2 + descent, abs=0.01)
    assert y - descent >= rect.y + rect.size and y + ascent <= h
    return "over"


@pdf_only
@pytest.mark.parametrize("width", [40, 72, 90, 144])
@pytest.mark.filterwarnings("ignore:QR is")
def test_under_the_qr(width):
    placement = QrPlacement(anchor="bottom-right", x=60, y=60, width=width)
    assert _check_line(_stamp(placement), placement) == "under"


@pdf_only
def test_only_on_the_stamped_page():
    placement = QrPlacement(page=2, anchor="top-left", x=36, y=36, width=90)
    out = _stamp(placement, pages=3)
    assert _lines(out, 0) == [] and _lines(out, 2) == []
    assert _check_line(out, placement, page=1) == "under"


@pdf_only
def test_above_a_qr_on_the_bottom_edge():
    placement = QrPlacement(anchor="bottom-left", x=100, y=0, width=100)
    assert _check_line(_stamp(placement), placement) == "over"


@pdf_only
@pytest.mark.parametrize("anchor", ["bottom-left", "bottom-right"])
@pytest.mark.filterwarnings("ignore:QR is")
def test_a_small_qr_in_the_corner_slides_the_line(anchor):
    placement = QrPlacement(anchor=anchor, x=0, y=40, width=36)
    out = _stamp(placement)
    assert _check_line(out, placement) == "under"
    [(_t, x, _y, size, _f)] = _lines(out)
    assert x == pytest.approx(2 if anchor == "bottom-left" else W - 2 - WIDTH * size, abs=0.01)


@pdf_only
def test_no_room_no_line_and_the_qr_is_still_stamped():
    from pypdf import PdfReader

    out = _stamp(QrPlacement(x=2, y=2, width=100), size=(104, 104))
    assert _lines(out) == []
    assert len(PdfReader(io.BytesIO(out)).pages[0].images) == 1


@pdf_only
def test_the_line_takes_the_qrs_ink():
    import re

    from pypdf import PdfReader

    def ink(**kw):
        out = _stamp(QrPlacement(x=60, y=60, width=90), **kw)
        drawing = PdfReader(io.BytesIO(out)).pages[0].get_contents().get_data().decode("latin-1")
        last = re.findall(r"([\d.]+) ([\d.]+) ([\d.]+) rg", drawing.split(f"({CAPTION})")[0])[-1]
        return tuple(round(float(v) * 255) for v in last)

    assert ink() == (0x0A, 0x0F, 0x1E)
    assert ink(dark_color="#7A1F2B") == (0x7A, 0x1F, 0x2B)
    assert ink(dark_color="navy") == (0, 0, 128)


@pdf_only
def test_the_qr_itself_is_as_before_the_line():
    """The same picture, pixel for pixel, at the same place as 53f3777 drew it."""
    from pypdf import PdfReader

    page = PdfReader(io.BytesIO(_stamp(QrPlacement(anchor="bottom-right", x=36, y=36, width=90)))).pages[0]
    [image] = page.images
    picture = image.image.convert("RGB")
    assert picture.size == (490, 490)
    assert hashlib.sha256(picture.tobytes()).hexdigest() == (
        "d7656c8f731496dda3120cc74c4dcf89b19c99e0db8963f8b39a38f7b9643df6"
    )
    assert "90 0 0 90 486 36 cm" in page.get_contents().get_data().decode("latin-1")
