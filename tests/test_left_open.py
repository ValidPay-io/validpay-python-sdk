"""A page whose own drawing leaves something open: the QR lands where it lands on any
other page, and the page draws what it drew (validpay/_close_page.py, _left_open.py).

The drawings are those of pages-left-open.json, the same file as in the Node SDK.
"""

import base64
import io
import json
import zlib
from pathlib import Path

import pytest

from validpay import QrPlacement
from validpay._close_page import _unpacked
from validpay._left_open import left_open

from .test_page_as_seen import (  # noqa: F401 (pytestmark: skipped without the extras)
    ANCHORS,
    _corner,
    _drawn,
    _expect,
    _look,
    _operations,
    _read,
    _stamp,
    pytestmark,
)

LEFT_OPEN = json.loads(Path(__file__).with_name("pages-left-open.json").read_text(encoding="utf-8"))
MB = 1024 * 1024
PLACE = QrPlacement(anchor="bottom-right", x=36, y=36, width=72)


def _steps(pdf: bytes) -> bytes:
    from pypdf import PdfReader

    return PdfReader(io.BytesIO(pdf)).pages[0].get_contents().get_data()


def _expect_behind(pdf: bytes, own: list, anchor: str = "bottom-right", index: int = 0) -> None:
    """The page draws what it drew, and the QR stands at its place."""
    seen = _look(pdf, index)
    _expect(seen, (612, 792), *_corner(anchor, (612, 792), 36, 72), 72)
    assert seen["own"] == own, "the page draws what it drew"


@pytest.mark.parametrize("row", LEFT_OPEN["pages"], ids=lambda row: row["name"])
def test_a_page_whose_own_drawing_leaves_something_open(row):
    from pypdf.errors import PyPdfError

    pieces = [piece.encode("latin-1") for piece in row["pieces"]]
    drawing = b"".join(pieces)
    try:
        before = _read(_operations(drawing))["own"]
    except PyPdfError:  # Its last text or list never ends, and draws nothing.
        before = _read(_operations(drawing[: drawing.rindex(b"BT")]))["own"]
    assert before, "the page draws something"
    for anchor in ANCHORS:
        _expect_behind(_stamp(_drawn(pieces), QrPlacement(anchor=anchor, x=36, y=36, width=72)), before, anchor)


@pytest.mark.parametrize("row", LEFT_OPEN["untouched"], ids=lambda row: row["name"])
def test_its_own_steps_are_not_touched_on_a_guess(row):
    [piece] = [piece.encode("latin-1") for piece in row["pieces"]]
    assert _steps(_stamp(_drawn([piece]), PLACE)).startswith(b"q\n" + piece)


@pytest.mark.parametrize("row", LEFT_OPEN["words"], ids=lambda row: row["name"])
def test_what_a_drawing_leaves_open(row):
    left = left_open([piece.encode("latin-1") for piece in row["pieces"]])
    assert left == (row["stray"], row["closings"].encode())


@pytest.mark.parametrize(
    "pieces",
    [
        [b"1 w", b"Q 0 0 10 10 re f\n"],
        [b"1 0 0 1 5", b"0 50 cm Q 0 0 10 10 re f\n"],
        [b"[ w Q ] 0 d "],
        [b"] 1 w Q "],
    ],
    ids=["where two pieces meet without a space", "where two numbers do", "in a list", "behind a bracket that closes nothing"],
)
def test_a_restore_stays_where_not_everything_was_understood(pieces):
    """Though nothing stands unused in front of it."""
    assert left_open(pieces) == ([[] for _ in pieces], b"")


def test_many_numbers_are_numbers():
    """More of them in a row than the pattern passes over at once."""
    assert left_open([b"[" + b"1 -2.5 " * 500 + b"] 0 d Q q"]) == ([[3507]], b"\nQ\n")
    assert left_open([b"1 " * 500 + b"Q "]) == ([[]], b"")


def test_as_much_left_open_as_is_closed():
    assert left_open([b"q " * 1_000]).closings == b"\n" + b"Q\n" * 1_000
    assert left_open([b"(" * 1_000]).closings == b"\n" + b"%)\n" * 1_000
    assert left_open([b"[" * 100 + b"]" * 100]) == ([[]], b"")


@pytest.mark.parametrize(
    "drawing",
    [
        b"BI /W 9 /H 1 /BPC 8 /CS /G ID \x01\x02",
        b"[" * 101 + b"]" * 101,
        b"(" * 1_001,
        b"q " * 1_001,
        b"q " * 1_000 + b"(a",
        b"/OC /L1 BDC " * 1_001,
    ],
    ids=["a picture without an end", "101 lists in lists", "texts in a text", "saves", "saves and a text", "layers"],
)
def test_what_is_not_read(drawing, monkeypatch):
    with pytest.raises(ValueError):
        left_open([drawing])
    file = _drawn([b"0 0 10 10 re f " + drawing])
    out = _stamp(file, PLACE)
    monkeypatch.setattr("validpay.pdf.close_what_is_left_open", lambda page: None)
    assert out == _stamp(file, PLACE)


STRAY = b"1 0 0 1 50 50 cm Q 0 0 10 10 re f"
OPEN = b"q 1 0 0 1 50 50 cm 0 0 10 10 re f"
A85, HEX, FLATE = "/ASCII85Decode", "/ASCIIHexDecode", "/FlateDecode"


@pytest.mark.parametrize(
    "steps, said",
    [
        (STRAY, ""),
        (STRAY, "/Filter null /DecodeParms null"),
        (zlib.compress(STRAY), f"/Filter {FLATE}"),
        (zlib.compress(STRAY), f"/Filter [{FLATE}]"),
        (zlib.compress(STRAY) + b"\r\n", f"/Filter {FLATE}"),
        # A save never closed: only a closing goes behind these.
        (zlib.compress(OPEN)[:-1], f"/Filter {FLATE}"),
        (zlib.compress(OPEN)[:-4], f"/Filter {FLATE}"),
        (zlib.compress(OPEN)[:-4] + b"none", f"/Filter {FLATE}"),
        (base64.a85encode(zlib.compress(OPEN), wrapcol=60) + b"~>", f"/Filter [{A85} {FLATE}]"),
        (base64.a85encode(OPEN) + b"~>", f"/Filter {A85}"),
        (OPEN.hex(" ").encode() + b">", f"/Filter {HEX}"),
        ((OPEN + b" ").hex().encode()[:-1] + b">", f"/Filter {HEX}"),
    ],
    ids=["not at all", "with a null", "as nearly every program does", "written as a list", "a line end counted in",
         "its check sum is a byte short", "it has none", "it does not fit", "in letters", "in letters only", "in the digits 0 to F", "the last digit, a 0, left out"],
)
def test_a_drawing_is_read_however_programs_usually_pack_it(steps, said):
    before = _read(_operations(OPEN))["own"]
    _expect_behind(_stamp(_drawn([(steps, said)]), PLACE), before)
    # Also beside a piece that lacks nothing.
    _expect_behind(_stamp(_drawn([b"1 w\n", (steps, said)]), PLACE), before)


#: Words that hardly repeat: what is cut off of them is some letters, not half of them.
WORDS = " ".join(format((n * 7919 + 13) % 9973, "x") for n in range(60)).encode()


@pytest.mark.parametrize(
    "drawing, closings",
    [
        (b"BT /F1 12 Tf (" + WORDS + b") Tj ET", b"%)\nET\n"),
        (b"BT /F1 12 Tf (one (" + WORDS + b")) Tj ET", b"%)\n%)\nET\n"),
        (b"BT /F1 12 Tf [(a) 10 (" + WORDS + b")] TJ ET", b"%)\n]\nET\n"),
        (b"BT /F1 12 Tf <" + WORDS.hex().encode() + b"> Tj ET", b">\nET\n"),
        (b"/OC /L1 BDC BT /F1 12 Tf (" + WORDS + b") Tj ET EMC", b"%)\nET\nEMC\n"),
        (b" ".join(b"%d w %d 0 5 5 re f" % (n * 7919 % 97, n % 5) for n in range(40)), b""),
    ],
    ids=["in a text", "in a text in a text", "in a list of texts", "in a text of numbers", "in a text, in a layer", "between its steps"],
)
def test_a_drawing_that_is_cut_off_gets_what_it_lacks_where_it_ends(drawing, closings):
    piece = zlib.compress(OPEN + b" " + drawing)[:-18]
    came = zlib.decompressobj().decompress(piece)
    assert len(OPEN) + 100 < len(came) < len(OPEN + drawing) - 10, "it is cut in front of what closes it"
    for steps, said in ((piece, f"/Filter {FLATE}"), (base64.a85encode(piece) + b"~>", f"/Filter [{A85} {FLATE}]")):
        out = _stamp(_drawn([(steps, said)]), PLACE)
        assert _steps(out).startswith(b"q\n" + came + b" \n" + closings + b"Q\n")
        _expect_behind(out, _read(_operations(came + b"\n" + closings))["own"])


def test_a_whole_piece_behind_one_that_is_cut_off():
    """The text of the first runs on through it, as in viewers; then it ends."""
    piece = zlib.compress(OPEN + b" BT /F1 12 Tf (" + WORDS + b") Tj ET")[:-18]
    out = _stamp(_drawn([(piece, f"/Filter {FLATE}"), b"0 0 30 30 re f\n"]), PLACE)
    assert b"0 0 30 30 re f\n \n%)\nET\nQ\n" in _steps(out)
    _expect_behind(out, _read(_operations(OPEN))["own"])


@pytest.mark.parametrize(
    "began, closings", [(b"[(a) -20 ", b"%)\n]\nET\n"), (b"(a ", b"%)\n%)\nET\n")], ids=["a list", "a text"]
)
def test_a_text_that_is_cut_off_behind_a_piece_that_began_something(began, closings):
    piece = zlib.compress(b"(" + WORDS + b")")[:-18]
    out = _stamp(_drawn([OPEN + b" BT /F1 12 Tf " + began, (piece, f"/Filter {FLATE}")]), PLACE)
    assert b" \n" + closings + b"Q\n" in _steps(out)
    _expect_behind(out, _read(_operations(OPEN))["own"])


ZIPPED = zlib.compress(STRAY)


def _flushed(steps: bytes) -> bytes:
    """Packed, and open for more."""
    packer = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return packer.compress(steps) + packer.flush(zlib.Z_FULL_FLUSH)


#: Packed line by line, each line's first byte says how (a predictor).
ROWS = zlib.compress(b"".join(b"\0" + STRAY.ljust(40)[i : i + 8] for i in range(0, 40, 8)))


@pytest.mark.parametrize(
    "steps, said",
    [
        (OPEN, "/F (other.txt)"),
        (ROWS, f"/Filter {FLATE} /DecodeParms << /Predictor 12 /Columns 8 >>"),
        (ROWS, f"/Filter {FLATE} /DP << /Predictor 12 /Columns 8 >>"),
        (zlib.compress(ZIPPED), f"/Filter [{FLATE} {FLATE}]"),
        # Read, but whether it came out as it went in is not known: a restore too many stays in it.
        (ZIPPED[:-1] + bytes([ZIPPED[-1] ^ 1]), f"/Filter {FLATE}"),
        (zlib.compress(STRAY.ljust(400))[:-5], f"/Filter {FLATE}"),
        (b"\x78\x9c" + _flushed(OPEN) + b"\x07", f"/Filter {FLATE}"),
        # Its steps would come out, but nobody looks for them.
        (b"\x78\x9d" + zlib.compress(OPEN)[2:], f"/Filter {FLATE}"),
        (b"\x79\x18" + zlib.compress(OPEN)[2:], f"/Filter {FLATE}"),
        (b"\x78\xbb" + zlib.compress(OPEN)[2:], f"/Filter {FLATE}"),
        (b"\x78", f"/Filter {FLATE}"),
        (b"\x78\x9c", f"/Filter {FLATE}"),
        (STRAY.hex().encode() + b">", f"/Filter {HEX}"),
        (zlib.compress(OPEN.ljust(5 * MB)), f"/Filter {FLATE}"),
        (OPEN.ljust(5 * MB), ""),
        (base64.a85encode(OPEN.ljust(36)) + b"z" * (5 * MB // 4) + b"~>", f"/Filter {A85}"),
    ],
    ids=["kept in a file of its own", "with a predictor", "the same, by its short name", "packed twice",
         "its check sum does not fit", "cut off", "damaged behind its first steps", "its first two bytes do not fit together",
         "they name another way of packing", "they ask for a dictionary", "a single byte", "its two first bytes alone", "in digits, with one",
         "5 MB in 5 KB", "5 MB", "5 MB of a million letters"],
)
def test_a_drawing_that_is_not_read_or_not_known_to_be_exact_is_stamped_as_it_is(steps, said, monkeypatch):
    file = _drawn([(steps, said)])
    out = _stamp(file, PLACE)
    monkeypatch.setattr("validpay.pdf.close_what_is_left_open", lambda page: None)
    assert out == _stamp(file, PLACE)


def test_a_restore_stays_beside_a_piece_in_letters():
    """What it restores could stand there, and whether that came out exactly is not known."""
    for move in (b"1 0 0 1 50 50 cm\n", b"1 0 0 1 50 50 cm Q\n"):
        for letters, how in ((move.hex().encode() + b">", HEX), (base64.a85encode(move) + b"~>", A85)):
            out = _steps(_stamp(_drawn([(letters, f"/Filter {how}"), b"1 w Q 0 0 10 10 re f\n"]), PLACE))
            assert move in out and b"1 w Q 0 0 10 10 re f" in out, how
    # Beside one that is not packed, or whose own check sum fits, it is taken out.
    move = b"1 0 0 1 50 50 cm\n"
    for piece in (move, (base64.a85encode(zlib.compress(move)) + b"~>", f"/Filter [{A85} {FLATE}]")):
        out = _steps(_stamp(_drawn([piece, b"1 w Q 0 0 10 10 re f\n"]), PLACE))
        assert b"1 w   0 0 10 10 re f" in out


def test_how_much_of_a_drawing_is_read(monkeypatch):
    closed = lambda *pieces: b"\nQ\n\nQ\n" in _steps(_stamp(_drawn([OPEN + b"\n", *pieces]), PLACE))  # noqa: E731
    assert closed()
    assert closed(b" " * (3 * MB))
    # A small piece named again and again counts each time.
    monkeypatch.setattr("validpay._close_page._MOST_BYTES", 10 * 1024)
    assert closed(*[b"1 w\n"] * 9)
    assert not closed(*[b"1 w\n"] * 10)


def test_no_more_is_unpacked_than_is_read():
    from pypdf import PdfReader

    def piece(steps, said):
        return PdfReader(io.BytesIO(_drawn([(steps, said)]))).pages[0]["/Contents"][0].get_object()

    zipped = piece(zlib.compress(b" " * MB), f"/Filter {FLATE}")
    assert _unpacked(zipped, MB) == (b" " * MB, True)
    cut = piece(zlib.compress(b" " * MB)[:-9], f"/Filter {FLATE}")
    came, exact = _unpacked(cut, MB)
    assert 2_001 < len(came) < MB and not exact
    letters = piece(b" " * 2_000 + b"~>", f"/Filter {A85}")
    assert _unpacked(letters, 2_002) == (b"", False)
    for one in (zipped, cut, letters):
        with pytest.raises(ValueError):
            _unpacked(one, 2_001)


@pytest.mark.parametrize("packed", [False, True])
def test_a_piece_that_two_pages_share(packed):
    """One page has nothing to restore where the other has."""
    pieces = [b"1 0 0 1 50 50 cm\n", b"q 1 0 0 1 50 50 cm\n", b"1 w Q 0 0 10 10 re f\n"]
    if packed:
        pieces = [(zlib.compress(piece), "/Filter /FlateDecode") for piece in pieces]
    file = _drawn(pieces, "[5 0 R 7 0 R]", "[6 0 R 7 0 R]")
    before = [_look(file, i)["own"] for i in range(2)]
    assert before[0] != before[1]
    out = file
    for i in range(2):
        out = _stamp(out, QrPlacement(page=i + 1, anchor="bottom-right", x=36, y=36, width=72))
    for i in range(2):
        _expect_behind(out, before[i], index=i)


def test_a_shape_that_nothing_paints():
    """pypdf clips the stamp to the page's box. A box that has begun in front of it and is
    drawn the other way round would cut a hole into that one, just where the QR stands."""
    pieces = [b"0 0 10 10 re f 612 0 -200 200 re"]
    out = _stamp(_drawn(pieces), PLACE)
    _expect_behind(out, _read(_operations(b"0 0 10 10 re f"))["own"])
    assert _steps(out).startswith(b"q\n" + pieces[0] + b" \nn\nQ\n")


def test_a_drawing_that_is_not_in_a_list():
    before = _read(_operations(OPEN))["own"]
    _expect_behind(_stamp(_drawn([OPEN], "5 0 R"), PLACE), before)


@pytest.mark.parametrize("space", [b"", b" "], ids=["meeting without a space", "with one"])
def test_a_comment_that_runs_on_into_the_next_piece(space):
    """Nothing is left open; but pypdf would end the comment, and the page would show a
    box that no viewer showed."""
    pieces = [b"0 0 10 10 re f % a" + space, b"0 0 30 30 re f\n0 0 5 5 re f" + space]
    before = _read(_operations(b"".join(pieces)))["own"]
    assert len(before) == 2
    _expect_behind(_stamp(_drawn(pieces), PLACE), before)


def test_pieces_that_meet_without_a_space():
    pieces = [b"q 0 0 10 10 re f", b"0 0 30 30 re f"]
    before = _read(_operations(b" ".join(pieces)))["own"]
    assert len(before) == 2
    _expect_behind(_stamp(_drawn(pieces), PLACE), before)


def test_a_page_that_lacks_nothing_is_stamped_as_before_byte_for_byte(monkeypatch):
    file = _drawn([b"q 1 0 0 1 50 50 cm 0 0 100 100 re f Q % a Q\n", b"BT /F1 12 Tf (q % ) Tj ET"])
    out = _stamp(file, PLACE)
    monkeypatch.setattr("validpay.pdf.close_what_is_left_open", lambda page: None)
    assert out == _stamp(file, PLACE)
