"""Where the QR lands on a page that is cropped, turned, or both: on the spot its
reader sees, upright, with its line under it.

The pages are the ones that every kit, the website and the API are held to
(pages-as-seen.json). What is drawn is read back from the finished file and
looked at the way a viewer shows it, by the numbers written down in SHOWN.
"""

import importlib.util
import io
import json
from pathlib import Path

import pytest

from validpay import QrPlacement, ValidPayError, embed_qr

pytestmark = pytest.mark.skipif(
    any(importlib.util.find_spec(m) is None for m in ("qrcode", "reportlab", "pypdf", "PIL")),
    reason="validpay[pdf] extras not installed",
)

PAGES = json.loads(Path(__file__).with_name("pages-as-seen.json").read_text(encoding="utf-8"))["pages"]

LETTER = (0, 0, 612, 792, 0, 1)
#: What a viewer shows of each page: left, bottom, right, top on the sheet, the
#: turn, the page's unit. By hand, from the entries in the table.
SHOWN = {
    "a plain Letter page": LETTER,
    "turned 90": (0, 0, 792, 612, 90, 1),
    "turned 180": (0, 0, 612, 792, 180, 1),
    "turned 270": (0, 0, 792, 612, 270, 1),
    "cropped to a check": (90, 500, 522, 698, 0, 1),
    "cropped and turned 90": (90, 100, 288, 532, 90, 1),
    "a sheet that begins at 1000, -200": (1000, -200, 1612, 592, 0, 1),
    "the same, turned 270": (1000, -200, 1792, 412, 270, 1),
    "cropped and turned 180": (90, 500, 522, 698, 180, 1),
    "cropped and turned 270": (90, 100, 288, 532, 270, 1),
    "a turn counted backwards (-90)": (0, 0, 792, 612, 270, 1),
    "more than once around (450)": (0, 0, 792, 612, 90, 1),
    "a crop with its corners the other way round": (90, 500, 522, 698, 0, 1),
    "a unit of its own, two points long": (0, 0, 306, 396, 0, 2),
    "a unit of its own, cropped and turned": (90, 100, 189, 316, 90, 2),
    "turn and crop written for the whole file, not on the page": (90, 100, 288, 532, 90, 1),
    "a crop larger than the sheet": LETTER,
    "a crop half off the sheet": (300, 600, 612, 792, 0, 1),
    "a crop beside the sheet": LETTER,
    "a crop of no height": LETTER,
    "a crop of three numbers": LETTER,
    "a crop that is no list": LETTER,
    "a turn of 45": LETTER,
    "a turn that is no number": LETTER,
    "a unit of zero": LETTER,
}
ANCHORS = ("top-left", "top-right", "bottom-left", "bottom-right")
CAPTION = "verify.keyhalve.com"
CAPTION_WIDTH = 8.78  # Helvetica's, per point of size


def _pdf(*rows) -> bytes:
    """A file of these pages, each entry written as the table gives it. Each page
    hangs in a branch of its own, for what is said "for the whole file"."""
    branches = " ".join(f"{3 + 3 * i} 0 R" for i in range(len(rows)))
    objects = ["<< /Type /Catalog /Pages 2 0 R >>",
               f"<< /Type /Pages /Kids [{branches}] /Count {len(rows)} >>"]
    for i, row in enumerate(rows):
        branch = 3 + 3 * i
        objects += [
            f"<< /Type /Pages /Parent 2 0 R /Kids [{branch + 1} 0 R] /Count 1 {row.get('file', '')} >>",
            f"<< /Type /Page /Parent {branch} 0 R /Contents {branch + 2} 0 R {row['page']} >>",
            "<< /Length 22 >>\nstream\n0.5 g 10 10 20 20 re f\nendstream",
        ]
    out, places = b"%PDF-1.7\n", []
    for number, body in enumerate(objects, 1):
        places.append(len(out))
        out += f"{number} 0 obj\n{body}\nendobj\n".encode()
    table = "".join(f"{place:010d} 00000 n \n" for place in places)
    return out + (
        f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n{table}"
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{len(out)}\n%%EOF\n"
    ).encode()


def _stamp(pdf: bytes, placement: QrPlacement) -> bytes:
    return embed_qr(pdf, "vp_0123456789abcdefghij", "B" * 43 + "=", placement, qr_mac="AbCdEfGh1234")


def _times(m, n):
    """The matrix that does ``m`` first, then ``n``."""
    a, b, c, d, e, f = (float(v) for v in m)
    p, q, r, s, t, u = n
    return (a * p + b * r, a * q + b * s, c * p + d * r, c * q + d * s, e * p + f * r + t, e * q + f * s + u)


def _look(pdf: bytes, index: int, shown) -> dict:
    """What a viewer shows on the page: for the stamp's clip, the QR and the line
    under it, three corners each (bottom left, bottom right, top left), counted
    in points from the LEFT and from the TOP of the page as shown."""
    from pypdf import PdfReader

    left, bottom, right, top, turn, unit = shown

    def spot(m, x, y):
        x, y = x * m[0] + y * m[2] + m[4], x * m[1] + y * m[3] + m[5]
        x, y = {
            0: (x - left, top - y),
            90: (y - bottom, x - left),
            180: (right - x, y - bottom),
            270: (top - y, right - x),
        }[turn]
        return (x * unit, y * unit)

    def corners(m, x=0.0, y=0.0, w=1.0, h=1.0):
        return [spot(m, x, y), spot(m, x + w, y), spot(m, x, y + h)]

    here, kept, box, text, size = (1, 0, 0, 1, 0, 0), [], None, None, None
    seen = {"operators": []}
    for operands, operator in PdfReader(io.BytesIO(pdf)).pages[index].get_contents().operations:
        seen["operators"].append(operator.decode())
        if operator == b"q":
            kept.append(here)
        elif operator == b"Q":
            here = kept.pop()
        elif operator == b"cm":
            here = _times(operands, here)
        elif operator == b"re":
            box = [float(v) for v in operands]
        elif operator == b"W":
            assert "clip" not in seen
            seen["clip"] = corners(here, *box)
        elif operator == b"Do":
            assert "qr" not in seen
            seen["qr"] = corners(here)
        elif operator == b"Tf":
            size = float(operands[1])
        elif operator == b"Tm":
            text = _times(operands, here)
        elif operator == b"Tj" and operands[0] == CAPTION:
            assert "line" not in seen
            seen["line"] = corners(text, 0, 0, size, size)
    return seen


def _expect(seen: dict, page, left: float, top: float, side: float) -> None:
    """The QR's square is there, upright and whole, and the line under it."""
    width, height = page
    near = lambda *spots: [pytest.approx(s, abs=0.001) for s in spots]  # noqa: E731
    assert seen["qr"] == near((left, top + side), (left + side, top + side), (left, top))
    assert seen["clip"] == near((0, height), (width, height), (0, 0)), "nothing of the stamp is cut away"
    size = max(6.0, round(side * 0.08, 1))
    x = min(max(left + (side - CAPTION_WIDTH * size) / 2, 2), width - 2 - CAPTION_WIDTH * size)
    under = top + side + 2 + size
    spots = [(x, under), (x + size, under), (x, under - size)]
    assert seen["line"] == [pytest.approx(s, abs=0.02) for s in spots]


def _corner(anchor: str, page, inset: float, side: float):
    width, height = page
    return (
        inset if anchor.endswith("left") else width - inset - side,
        inset if anchor.startswith("top") else height - inset - side,
    )


def test_every_page_of_the_table_is_looked_at():
    assert [row["name"] for row in PAGES] == list(SHOWN)
    for row in PAGES:
        left, bottom, right, top, turn, unit = SHOWN[row["name"]]
        size = [(right - left) * unit, (top - bottom) * unit]
        assert row["seen"] == (size if turn in (0, 180) else size[::-1]), row["name"]


@pytest.mark.parametrize("row", PAGES, ids=lambda row: row["name"])
def test_the_qr_and_its_line_stand_where_the_reader_sees_them(row):
    for anchor in ANCHORS:
        out = _stamp(_pdf(row), QrPlacement(anchor=anchor, x=36, y=36, width=72))
        _expect(_look(out, 0, SHOWN[row["name"]]), row["seen"], *_corner(anchor, row["seen"], 36, 72), 72)


def test_a_file_of_all_these_pages():
    out = _pdf(*PAGES)
    for number in range(1, len(PAGES) + 1):
        out = _stamp(out, QrPlacement(page=number, anchor="bottom-right", x=18, y=18, width=90))
    for i, row in enumerate(PAGES):
        _expect(_look(out, i, SHOWN[row["name"]]), row["seen"], *_corner("bottom-right", row["seen"], 18, 90), 90)


def test_a_page_that_says_nothing_is_drawn_as_before():
    """No matrix is written on it: the stamp's part (after the page's own q g re f Q)
    begins with its clip."""
    plain, turned = (
        _look(_stamp(_pdf(row), QrPlacement(anchor="bottom-right", x=36, y=36, width=72)), 0, SHOWN[row["name"]])["operators"]
        for row in PAGES[:2]
    )
    assert PAGES[0]["plain"] and plain[:9] == ["q", "g", "re", "f", "Q", "q", "re", "W", "n"]
    assert turned[5:10] == ["q", "cm", "re", "W", "n"]
    assert [o for o in turned if o != "cm"] == [o for o in plain if o != "cm"]


@pytest.mark.parametrize("anchor", ANCHORS)
@pytest.mark.parametrize("turn", [0, 90, 180, 270])
def test_a_qr_flush_with_the_edge_is_on_the_page(anchor, turn):
    """A4, 26 mm: the sum comes out 1e-13 pt over the page's height."""
    sheet = (841.89, 595.28) if turn in (90, 270) else (595.28, 841.89)
    row = {"page": f"/MediaBox [0 0 {sheet[0]} {sheet[1]}] /Rotate {turn}"}
    out = _stamp(_pdf(row), QrPlacement(anchor=anchor, x=0, y=0, width=26, units="mm"))
    side = 26 * 72 / 25.4
    [left, top] = _corner(anchor, (595.28, 841.89), 0, side)
    seen = _look(out, 0, (0, 0, *sheet, turn, 1))
    assert seen["qr"][2] == pytest.approx((left, top), abs=0.001)


@pytest.mark.parametrize("name", ["cropped to a check", "cropped and turned 90", "a crop half off the sheet"])
def test_a_place_off_the_part_that_is_shown_is_refused(name):
    """It would be on the sheet, but nobody would see it."""
    [row] = [row for row in PAGES if row["name"] == name]
    width, height = row["seen"]
    for x, y in ((width - 71.99, 0), (0, height - 71.99), (-0.01, 0), (0, -0.01)):
        with pytest.raises(ValidPayError, match="off the page"):
            _stamp(_pdf(row), QrPlacement(x=x, y=y, width=72))
