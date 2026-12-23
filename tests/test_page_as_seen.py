"""Where the QR lands on a page that is cropped, turned, or both: on the spot its
reader sees, upright, with its line under it.

The pages are those of pages-as-seen.json, the same file as in the Node SDK. What
is drawn is read back from the finished file and looked at the way a viewer shows
it, by the numbers written down in SHOWN.

And pages whose own drawing leaves something open, or that share their drawing
(validpay/_left_open.py): the QR lands where it lands on any other page.
"""

import importlib.util
import io
import json
import re
from pathlib import Path

import pytest

from validpay import QrPlacement, ValidPayError, embed_qr
from validpay._left_open import left_open
from validpay._page_as_seen import PageAsSeen, page_as_seen

pytestmark = pytest.mark.skipif(
    any(importlib.util.find_spec(m) is None for m in ("qrcode", "reportlab", "pypdf", "PIL")),
    reason="validpay[pdf] extras not installed",
)

TABLE = json.loads(Path(__file__).with_name("pages-as-seen.json").read_text(encoding="utf-8"))
PAGES, NULLS = TABLE["pages"], TABLE["nulls"]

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
    "a page that names no sheet": LETTER,
    "a sheet of three numbers": LETTER,
    "boxes whose numbers stand elsewhere in the file": (90, 500, 522, 698, 0, 1),
}
#: Page drawings that leave something open, the same as in the Node SDK's tests.
LEFT_OPEN = json.loads(Path(__file__).with_name("pages-left-open.json").read_text(encoding="utf-8"))
ANCHORS = ("top-left", "top-right", "bottom-left", "bottom-right")
CAPTION = "verify.keyhalve.com"
CAPTION_WIDTH = 8.78  # Helvetica's, per point of size


def _file(objects) -> bytes:
    """A PDF of these objects; the first is its catalog."""
    out, places = b"%PDF-1.7\n", []
    for number, body in enumerate(objects, 1):
        places.append(len(out))
        out += b"%d 0 obj\n%b\nendobj\n" % (number, body if isinstance(body, bytes) else body.encode())
    table = "".join(f"{place:010d} 00000 n \n" for place in places)
    return out + (
        f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n{table}"
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{len(out)}\n%%EOF\n"
    ).encode()


def _stream(steps: bytes) -> bytes:
    return b"<< /Length %d >>\nstream\n%b\nendstream" % (len(steps), steps)


def _pdf(*rows) -> bytes:
    """A file of these pages, each entry written as the table gives it. Each page
    hangs in a branch of its own, for what is said "for the whole file"."""
    elsewhere = []

    def said(row):
        """A number in braces stands in an object of its own."""
        for number in re.findall(r"\{(\d+)\}", row["page"]):
            elsewhere.append(number)
        places = iter(range(3 + 3 * len(rows) + len(elsewhere) - row["page"].count("{"), 10**6))
        return re.sub(r"\{\d+\}", lambda _: f"{next(places)} 0 R", row["page"])

    branches = " ".join(f"{3 + 3 * i} 0 R" for i in range(len(rows)))
    objects = ["<< /Type /Catalog /Pages 2 0 R >>",
               f"<< /Type /Pages /Kids [{branches}] /Count {len(rows)} >>"]
    for i, row in enumerate(rows):
        branch = 3 + 3 * i
        objects += [
            f"<< /Type /Pages /Parent 2 0 R /Kids [{branch + 1} 0 R] /Count 1 {row.get('file', '')} >>",
            f"<< /Type /Page /Parent {branch} 0 R /Contents {branch + 2} 0 R {said(row)} >>",
            _stream(b"0.5 g 10 10 20 20 re f"),
        ]
    return _file(objects + elsewhere)


def _drawn(pieces, *contents) -> bytes:
    """A file of Letter pages that share their font and these pieces of drawing: a page
    for each of ``contents``, or one page with all the pieces. Object 5 is the first
    piece, the one after the last a list of them all."""
    first = 5
    whole = "[" + " ".join(f"{first + i} 0 R" for i in range(len(pieces))) + "]"
    contents = contents or (whole,)
    pages = first + len(pieces) + 1
    return _file([
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [" + " ".join(f"{pages + i} 0 R" for i in range(len(contents)))
        + f"] /Count {len(contents)} /MediaBox [0 0 612 792] /Resources 3 0 R >>",
        "<< /Font << /F1 4 0 R >> >>",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        *map(_stream, pieces),
        whole,
        *(f"<< /Type /Page /Parent 2 0 R /Contents {c} >>" for c in contents),
    ])


def _stamp(pdf: bytes, placement: QrPlacement) -> bytes:
    return embed_qr(pdf, "vp_0123456789abcdefghij", "B" * 43 + "=", placement, qr_mac="AbCdEfGh1234")


def _times(m, n):
    """The matrix that does ``m`` first, then ``n``."""
    a, b, c, d, e, f = (float(v) for v in m)
    p, q, r, s, t, u = n
    return (a * p + b * r, a * q + b * s, c * p + d * r, c * q + d * s, e * p + f * r + t, e * q + f * s + u)


def _look(pdf: bytes, index: int, shown=LETTER) -> dict:
    """What a viewer shows on the page: see _read."""
    from pypdf import PdfReader

    return _read(PdfReader(io.BytesIO(pdf)).pages[index].get_contents().operations, shown)


def _operations(steps: bytes):
    from pypdf.generic import ContentStream, DecodedStreamObject

    stream = DecodedStreamObject()
    stream.set_data(steps)
    return ContentStream(stream, None).operations


#: Two steps written without a space between them, as viewers read them.
GLUED = {b"fq": [b"f", b"q"], b"gq": [b"g", b"q"]}


def _read(operations, shown=LETTER) -> dict:
    """For the stamp's clip, the QR and the line under it, three corners each (bottom
    left, bottom right, top left), counted in points from the LEFT and from the TOP of
    the page as shown. And what the page draws itself, with what clips it."""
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

    here, clips, kept, box, text, size = (1, 0, 0, 1, 0, 0), [], [], None, None, None
    seen = {"operators": [], "own": []}
    steps = [(operands, step) for operands, operator in operations for step in GLUED.get(operator, [operator])]
    for operands, operator in steps:
        seen["operators"].append(operator.decode())
        if operator == b"q":
            kept.append((here, clips))
        elif operator == b"Q":
            here, clips = kept.pop() if kept else (here, clips)  # nothing kept: passed over
        elif operator == b"cm":
            here = _times(operands, here)
        elif operator == b"re":
            box = [float(v) for v in operands]
        elif operator == b"W":
            clips = [*clips, corners(here, *box)]
        elif operator == b"f":
            seen["own"].append((corners(here, *box), clips))
        elif operator == b"Do":
            assert "qr" not in seen
            seen["qr"] = corners(here)
            [seen["clip"]] = clips
        elif operator == b"Tf":
            size = float(operands[1])
        elif operator == b"Tm":
            text = _times(operands, here)
        elif operator == b"Tj" and operands[0] == CAPTION:
            assert "line" not in seen
            seen["line"] = corners(text, 0, 0, size, size)
            [seen["line's clip"]] = clips
        elif operator == b"Tj":
            seen["own"].append((operands[0], corners(here), clips))
    return seen


def _expect(seen: dict, page, left: float, top: float, side: float) -> None:
    """The QR's square is there, upright and whole, and the line under it."""
    width, height = page
    near = lambda *spots: [pytest.approx(s, abs=0.001) for s in spots]  # noqa: E731
    assert seen["qr"] == near((left, top + side), (left + side, top + side), (left, top))
    assert seen["clip"] == near((0, height), (width, height), (0, 0)), "nothing of the stamp is cut away"
    assert seen["line's clip"] == seen["clip"]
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


@pytest.mark.parametrize("x, width", [(float("nan"), 72), (36, float("nan")), (float("inf"), 72)])
def test_a_place_that_is_no_number_is_refused(x, width):
    with pytest.raises(ValidPayError, match="off the page"):
        _stamp(_pdf(PAGES[0]), QrPlacement(x=x, y=36, width=width))


@pytest.mark.parametrize("row", NULLS, ids=lambda row: row["name"])
def test_an_entry_that_is_null_counts_as_left_out(row):
    from pypdf import PdfReader

    seen = page_as_seen(PdfReader(io.BytesIO(_pdf(row))).pages[0])
    assert [seen.width, seen.height] == row["seen"]


@pytest.mark.parametrize("unit", [10**306, 10**400], ids=["the page would be", "it is itself"])
def test_a_unit_past_all_size_counts_as_none(unit):
    """(pypdf 6 does not read a number that long; older ones do.)"""
    page = {"/MediaBox": [0, 0, 612, 792], "/UserUnit": unit}
    assert page_as_seen(page) == PageAsSeen(612, 792, (1, 0, 0, 1, 0, 0))


@pytest.mark.parametrize("row", LEFT_OPEN["pages"], ids=lambda row: row["name"])
def test_a_page_whose_own_drawing_leaves_something_open(row):
    pieces = [piece.encode("latin-1") for piece in row["pieces"]]
    before = _read(_operations(b"".join(pieces)))["own"]
    assert before, "the page draws something"
    for anchor in ANCHORS:
        seen = _look(_stamp(_drawn(pieces), QrPlacement(anchor=anchor, x=36, y=36, width=72)), 0)
        _expect(seen, (612, 792), *_corner(anchor, (612, 792), 36, 72), 72)
        assert seen["own"] == before, "the page draws what it drew"


@pytest.mark.parametrize("row", LEFT_OPEN["words"], ids=lambda row: row["name"])
def test_what_a_drawing_leaves_open(row):
    assert left_open(row["drawing"].encode("latin-1")) == (row["open"], row["stray"], row["comment"])


def test_many_numbers_are_numbers():
    """More of them in a row than the pattern passes over at once."""
    assert left_open(b"[" + b"1 -2.5 " * 500 + b"] 0 d Q q") == (1, [3507], False)


def test_a_page_without_a_drawing():
    out = _stamp(_drawn([b""], "null"), QrPlacement(anchor="top-left", x=36, y=36, width=72))
    _expect(_look(out, 0), (612, 792), 36, 36, 72)


NO_END = b"q BI /W 9 /H 1 /BPC 8 /CS /G ID \x01\x02"


@pytest.mark.parametrize(
    "pieces",
    [[b"q 1 0 0 1 50 50 cm 0 0 100 100 re f Q % a Q\n", b"BT /F1 12 Tf (q % ) Tj ET"], [NO_END]],
    ids=["an ordinary page", "one that cannot be read: a picture without an end"],
)
def test_a_page_is_stamped_as_before_byte_for_byte(pieces, monkeypatch):
    with pytest.raises(ValueError):
        left_open(NO_END)
    file = _drawn(pieces)
    place = QrPlacement(anchor="bottom-right", x=36, y=36, width=72)
    out = _stamp(file, place)
    monkeypatch.setattr("validpay.pdf.close_what_is_left_open", lambda page, others: None)
    assert out == _stamp(file, place)


def test_a_comment_that_runs_on_into_the_next_piece():
    """Nothing is left open; but pypdf would end the comment, and the page would show
    a box that no viewer showed."""
    pieces = [b"0 0 10 10 re f % a", b"0 0 30 30 re f\n0 0 5 5 re f"]
    before = _read(_operations(b"".join(pieces)))["own"]
    assert len(before) == 2
    seen = _look(_stamp(_drawn(pieces), QrPlacement(anchor="top-left", x=36, y=36, width=72)), 0)
    _expect(seen, (612, 792), 36, 36, 72)
    assert seen["own"] == before


CONTENTS = {"one piece": "5 0 R", "the list": "7 0 R", "a list of its own": "[5 0 R 6 0 R]", "a list of one": "[5 0 R]"}


@pytest.mark.parametrize("first", CONTENTS)
@pytest.mark.parametrize("second", CONTENTS)
def test_pages_that_share_their_drawing(first, second):
    """The QR is on the page asked for, and on no other; and the other keeps what it
    shows. (They share their /Resources too: only then does the other page know the
    QR's picture.)"""
    file = _drawn([b"0.5 g 100 100 50 50 re f", b"0 g 200 300 20 20 re f"], CONTENTS[first], CONTENTS[second])
    before = [_look(file, i)["own"] for i in range(2)]
    out = file
    for i, anchor in enumerate(("top-left", "bottom-right")):
        place = QrPlacement(page=i + 1, anchor=anchor, x=36, y=36, width=72)
        alone = _stamp(file, place)
        assert "qr" not in _look(alone, 1 - i) and "line" not in _look(alone, 1 - i)
        out = _stamp(out, place)
        for pdf in (alone, out):
            _expect(_look(pdf, i), (612, 792), *_corner(anchor, (612, 792), 36, 72), 72)
            assert [_look(pdf, k)["own"] for k in range(2)] == before
