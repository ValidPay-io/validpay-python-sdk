"""NEVER MERGE: for the test server only. Ordinary pages are byte for byte what they
were, and every protection of the pages as a reader sees them is missed by a test when
it is taken out (in a copy of the kit, one at a time)."""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
A, B, L = "validpay/_page_as_seen.py", "validpay/pdf.py", "validpay/_own_drawing.py"
SEEN, OPEN = "tests/test_page_as_seen.py", "tests/test_left_open.py"
TURN = "return int(turn) % 360 if turn % 90 == 0 else 0"
UNIT = "return unit if unit > 0 and math.isfinite(unit * longest) else 1.0"
GIVE = "    give_its_own_drawing(page, (other for i, other in enumerate(writer.pages) if i != idx))\n"
ON_IT = "".join(f"        {a}{b} {than} {c}\n" for a, b, than, c in (("", "rect.x", ">=", "-_LAST_DIGIT_PT"), ("and ", "rect.y", ">=", "-_LAST_DIGIT_PT"), ("and ", "rect.x + rect.size", "<=", "page_w + _LAST_DIGIT_PT"), ("and ", "rect.y + rect.size", "<=", "page_h + _LAST_DIGIT_PT")))
OFF_IT = "".join(f"        {a}not {b} {than} {c}\n" for a, b, than, c in (("", "rect.x", "<", "-_LAST_DIGIT_PT"), ("and ", "rect.y", "<", "-_LAST_DIGIT_PT"), ("and ", "rect.x + rect.size", ">", "page_w + _LAST_DIGIT_PT"), ("and ", "rect.y + rect.size", ">", "page_h + _LAST_DIGIT_PT")))
MERGE = "    if seen.lies_as_shown:\n        page.merge_page(stamp)\n    else:\n        page.merge_transformed_page(stamp, seen.matrix)\n"
BREAKS = {
    "the kit of before: the whole sheet as it lies": [(B, "    seen = page_as_seen(reader.pages[idx])\n    page_w, page_h = seen.width, seen.height\n", "    seen = page_as_seen({})\n    page_w, page_h = float(reader.pages[idx].mediabox.width), float(reader.pages[idx].mediabox.height)\n")],
    "the crop is not looked at": [(A, 'crop = _box(page, "/CropBox") or sheet', "crop = sheet")],
    "a crop may reach past its sheet": [(A, "both = (max(sheet[0], crop[0]), max(sheet[1], crop[1]), min(sheet[2], crop[2]), min(sheet[3], crop[3]))", "both = crop")],
    "a crop beside its sheet is taken": [(A, "return both if both[0] < both[2] and both[1] < both[3] else sheet", "return both")],
    "corners the other way round are not put in order": [(A, "box = (min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1))", "box = (x0, y0, x1, y1)")],
    "a box that is not four numbers breaks off": [(A, "    except Exception:  # none, or not four numbers\n", "    except KeyError:\n")],
    "a turn that is no number breaks off": [(A, '        turn = _number(page["/Rotate"])\n    except Exception:', '        turn = _number(page["/Rotate"])\n    except KeyError:')],
    "the turn is not looked at": [(A, TURN, "return 0")],
    "a turn counted backwards is none": [(A, TURN, "return int(turn) % 360 if turn % 90 == 0 and turn > 0 else 0")],
    "90 and 270 are swapped": [(A, "    if turn == 90:\n        return", "    if turn == 270:\n        return"), (A, "    if turn == 270:\n        return PageAsSeen(height, width, (0, -one", "    if turn == 90:\n        return PageAsSeen(height, width, (0, -one")],
    "a turned page keeps its sides": [(A, "return PageAsSeen(height, width, (0, one, -one, 0, right, bottom))", "return PageAsSeen(width, height, (0, one, -one, 0, right, bottom))")],
    "the page's unit is not looked at": [(A, UNIT, "return 1.0")],
    "a unit of zero is taken": [(A, UNIT, "return unit if math.isfinite(unit * longest) else 1.0")],
    "a unit past all size is taken": [(A, " and math.isfinite(unit * longest)", "")],
    "the matrix is not in the page's unit": [(A, "one = 1 / unit", "one = 1.0")],
    "a sheet's own beginning is forgotten": [(A, "return PageAsSeen(width, height, (one, 0, 0, one, left, bottom))", "return PageAsSeen(width, height, (one, 0, 0, one, 0, 0))")],
    "the matrix is written on every page": [(B, MERGE, "    page.merge_transformed_page(stamp, seen.matrix)\n")],
    "the matrix is never written": [(B, MERGE, "    page.merge_page(stamp)\n")],
    "a sum's last digit refuses a QR at the edge": [(B, "_LAST_DIGIT_PT = 1e-6", "_LAST_DIGIT_PT = 0.0")],
    "a QR may stand a little off the page": [(B, "_LAST_DIGIT_PT = 1e-6", "_LAST_DIGIT_PT = 0.02")],
    "a place off the page is drawn": [(B, "    if not on_the_page:\n", "    if False:\n")],
    "a place that is no number is not noticed": [(B, ON_IT, OFF_IT)],
    "the pages are counted as the file counts them": [(B, GIVE, "    give_its_own_drawing(page, (writer.pages[i] for i in range(page_count) if i != idx))\n")],
    # What pages share.
    "the page draws into what it shares": [(B, GIVE, "")],
    "a page with the same list is seen, one with the same piece is not": [(L, "places = [place, *(found if isinstance(found, list) else [])]", "places = [place]")],
    "every page gets a drawing of its own": [(L, "    if only_pieces and not any(places & _places(other) for other in others):\n        return\n", "")],
    "a list that holds what is no piece is left to pypdf": [(L, "only_pieces and not any(", "not any(")],
    "any number of pieces": [(L, "    if len(listed) > _MOST_PIECES:\n        raise _too_large()\n", "")],
    "any number of bytes": [(L, "            if len(drawn) > _MOST_BYTES:\n                raise _too_large()\n", "")],
    "the pieces are joined with a line end": [(L, 'piece.get_data() + b" "', 'piece.get_data() + b"\\n"')],
    "the pieces are joined with nothing": [(L, 'piece.get_data() + b" "', "piece.get_data()")],
}


C, D = "validpay/_left_open.py", "validpay/_close_page.py"
KEYS = 'key in ("/DecodeParms", "/DP", "/F")'
CLOSING = {
    "the page is not made to close anything": [(B, "    close_what_is_left_open(page)\n", "")],
    "it is made to close after the QR is drawn": [(B, "    close_what_is_left_open(page)\n", ""), (B, "    out = io.BytesIO()\n    writer.write(out)\n", "    close_what_is_left_open(page)\n    out = io.BytesIO()\n    writer.write(out)\n")],
    "a restore too many stays": [(D, '        for at in stray[n] if stray else ():\n            drawn[start + at] = ord(" ")\n', "")],
    "one is taken out of a piece in letters too": [(D, "    if not all(exact):\n", "    if False:\n")],
    "only the piece that it stands in must have come out exactly": [(D, "    if not all(exact):\n        stray = []\n", "    stray = [places if known else [] for places, known in zip(stray, exact)]\n")],
    "nothing is put behind": [(D, "bytes(drawn + closings)", "bytes(drawn)")],
    "what is packed in letters is not read": [(D, "exact = packings[:1] not in ([_ASCII85], [_HEX])", "exact = True")],
    "the digits 0 to F are not read": [(D, "not in ([_ASCII85], [_HEX])", "not in ([_ASCII85],)")],
    "a last digit that is left out breaks it off": [(D, '(digits + b"0" * (len(digits) % 2))', "digits")],
    "a packing named in a list is not known": [(D, "(said if isinstance(said, list) else [said])", "[said]")],
    "how it is packed is not asked further": [(D, KEYS, 'key in ("/DP", "/F")')],
    "... nor by its short name": [(D, KEYS, 'key in ("/DecodeParms", "/F")')],
    "one kept in a file of its own is read": [(D, KEYS, 'key in ("/DecodeParms", "/DP")')],
    "a null counts as something said": [(D, "return None if isinstance(said, NullObject) else said", "return said")],
    "a small piece counts as what it is, however often it is named": [(D, "_LEAST_A_PIECE = 1024", "_LEAST_A_PIECE = 1")],
    "letters of any size are read": [(D, '    if len(steps) > left:\n        raise ValueError("a drawing too large to be read here")\n', "")],
    "a drawing of any size is unpacked": [(D, "flate.decompress(steps[2:], left)", "flate.decompress(steps[2:])")],
    "one too large is read as far as it goes": [(D, '        if not flate.eof and (flate.unconsumed_tail or len(steps) == left):\n            raise ValueError("a drawing too large to be read here")\n', "")],
    "a check sum that is cut short ends the reading": [(D, "flate = zlib.decompressobj(-zlib.MAX_WBITS)\n        steps = flate.decompress(steps[2:], left)\n", 'flate = zlib.decompressobj()\n        steps = flate.decompress(steps, left)\n        if not flate.eof:\n            raise ValueError("cut off")\n')],
    "a name with a byte 80 in it is a name like any other": [(C, "            if not thing.isascii():\n                understood = False\n", "")],
    "the check sum is not looked at": [(D, 'exact = flate.unused_data[:4] == zlib.adler32(steps).to_bytes(4, "big")', "exact = True")],
    "less is read than is said": [(D, "_MOST_BYTES = 4 *", "_MOST_BYTES = 2 *")],
    "more is read than is said": [(D, "_MOST_BYTES = 4 *", "_MOST_BYTES = 6 *")],
    "a drawing that cannot be read breaks the stamp off": [(D, "    except Exception:  # No drawing, or it cannot be read here.\n", "    except KeyError:\n")],
    "a drawing that is not in a list is lost": [(D, "for ref in found if isinstance(found, list) else [found]:", "for ref in found if isinstance(found, list) else []:")],
    "its pieces are joined with a line end": [(D, 'drawn += piece + b" "', 'drawn += piece + b"\\n"')],
    "its pieces are joined with nothing": [(D, 'drawn += piece + b" "', "drawn += piece")],
    "a comment at a piece's end is not looked at": [(D, '    runs_on = any(b"%" in piece[max(piece.rfind(b"\\r"), piece.rfind(b"\\n")) + 1 :] for piece in pieces[:-1])\n', "    runs_on = False\n")],
    "every page is written anew": [(D, "    if not (closings or any(stray) or runs_on):\n        return\n", "")],
    "one closing, however many are lacking": [(C, 'b"Q\\n" * opened', 'b"Q\\n" * min(opened, 1)')],
    "a restore that throws away what stands in front of it counts as one too many": [(C, '            elif thing == b"Q" and unused:\n                understood = False\n', "")],
    "pieces that meet without a space are read as two words": [(C, "            seams.append(length - 1)\n", "            pass\n")],
    "... or only two numbers that meet": [(C, 'at if thing is None else found.start("thing")', 'was if thing is None else found.start("thing")')],
    "a text or a comment that runs on makes the page one that is not understood": [(C, 'at if thing is None else found.start("thing")', "at")],
    "the sign that a backslash takes from the next piece is not looked at": [(C, "                if is_seam(mark.end() - 1):\n                    understood = False  # A backslash takes the sign behind it, and which one that is they do not agree.\n", "")],
    "a name as the last word takes in what is put behind it": [(C, "runs_on = last not in _SPACE and (is_name or not understood)", "runs_on = False")],
    "a comment at the drawing's end is not looked at": [(C, "if comment or runs_on or lacks else", "if runs_on or lacks else")],
    "a layer is left open": [(C, ' + b"EMC\\n" * layers', "")],
    "one layer is closed, however many there are": [(C, 'b"EMC\\n" * layers', 'b"EMC\\n" * min(layers, 1)')],
    "a part without a list of values is no part": [(C, 'elif thing in (b"BDC", b"BMC"):', 'elif thing in (b"BDC",):')],
    "an end of a part too many counts for the next one": [(C, "layers = max(0, layers - 1)", "layers -= 1")],
    "a text object is left open": [(C, '(b"ET\\n" if in_text else b"") + ', "")],
    "one that is closed gets an end too": [(C, 'in_text = thing == b"BT"', "in_text = True")],
    "any number of layers": [(C, "if opened + layers + sum(", "if opened + sum(")],
    "a bracket stands without a percent sign": [(C, 'b"%)\\n" * len(end)', 'b")\\n" * len(end)')],
    "one bracket, however many are lacking": [(C, 'b"%)\\n" * len(end)', 'b"%)\\n"')],
    "what never ends is closed from the outside in": [(C, "missing = ends[::-1] if", "missing = ends if")],
    # What is read of a piece that is cut off, or packed as nobody unpacks it.
    "a drawing that is cut off is not read": [(D, "        if not flate.eof and (flate.unconsumed_tail or len(steps) == left):\n", "        if not flate.eof:\n")],
    "one that is cut off counts as read exactly": [(D, 'exact = flate.unused_data[:4] == zlib.adler32(steps).to_bytes(4, "big")', 'exact = not flate.eof or flate.unused_data[:4] == zlib.adler32(steps).to_bytes(4, "big")')],
    "letters around a packing whose check sum fits are not known to be exact": [(D, 'exact = flate.unused_data[:4] ==', 'exact = exact and flate.unused_data[:4] ==')],
    "how a piece begins is not looked at": [(D, '        if method % 16 != 8 or (method * 256 + check) % 31 != 0 or check & 32:\n            raise ValueError("a drawing that nobody unpacks")\n', "")],
    "... nor which way of packing it names": [(D, "if method % 16 != 8 or ", "if ")],
    "... nor whether its first two bytes fit together": [(D, "(method * 256 + check) % 31 != 0 or ", "")],
    "... nor whether it asks for a dictionary": [(D, " or check & 32:", ":")],
    "any number of closings": [(C, "_MOST_LEFT_OPEN = 1_000", "_MOST_LEFT_OPEN = 1_001")],
    "lists in lists to any depth": [(C, "_DEEPEST_LIST = 100", "_DEEPEST_LIST = 101")],
    "a word nobody knows is passed over": [(C, '                understood = False\n                opened += thing.count(b"q")\n', '                opened += thing.count(b"q")\n')],
    "a save inside a word is not counted": [(C, '                opened += thing.count(b"q")\n', "")],
    "a step inside a list counts": [(C, "if thing not in _STEPS or ends:", "if thing not in _STEPS:")],
    "a bracket that closes nothing is passed over": [(C, "            if not ends or ends.pop() != thing:\n                understood = False\n", "            if ends:\n                ends.pop()\n")],
    "a bracket behind a backslash counts": [(C, 'rb"\\\\.|[()]"', 'rb"[()]"')],
    "any EI ends a picture": [(C, "        if _TEXT_BEHIND.fullmatch(drawing, found.end(), min(found.end() + 16, len(drawing))):\n", "        if True:\n")],
    "dots written as letters are read as any bytes": [(C, '                if letters:  # They end at a "~"; an EI among them is none.\n', "                if False:\n")],
    "a restore at a piece's beginning is looked for in the piece before": [(C, "starts[n + 1] <= place", "starts[n + 1] < place")],
}
if (ROOT / D).exists():
    BREAKS.update(CLOSING)


def run(at, *args):
    env = {**os.environ, "PYTHONPATH": str(at), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, *args], cwd=at, env=env, capture_output=True, text=True, timeout=300)


def its_tests_on_a_copy(tmp_path, edits, *tests):
    at = tmp_path / "kit"
    shutil.copytree(ROOT, at, ignore=shutil.ignore_patterns(".git", ".venv", "venv", "*.egg-info", "__pycache__", "old_kit", "test_zz_breaks.py"))
    for name, old, new in edits:
        text = (at / name).read_text(encoding="utf-8")
        assert text.count(old) == 1, (name, text.count(old), old)
        (at / name).write_text(text.replace(old, new), encoding="utf-8")
    return run(at, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *tests)


def test_control_the_copy_itself_is_green_and_nothing_is_skipped(tmp_path):
    r = its_tests_on_a_copy(tmp_path, [], *sorted(t for t in (SEEN, OPEN) if (ROOT / t).exists()))
    assert r.returncode == 0, r.stdout[-2000:]
    assert re.search(r"\d+ passed", r.stdout) and "skipped" not in r.stdout, r.stdout[-300:]


@pytest.mark.parametrize("name", BREAKS)
def test_a_breakage_is_noticed(tmp_path, name):
    r = its_tests_on_a_copy(tmp_path, BREAKS[name], OPEN if name in CLOSING else SEEN)
    assert r.returncode == 1 and "1 failed" in r.stdout, f"SURVIVED: {name}\n{r.stdout[-600:]}{r.stderr[-300:]}"


def test_ordinary_pages_are_byte_for_byte_what_they_were(tmp_path):
    made = {}
    for name, at in (("before", ROOT / "tests" / "old_kit"), ("now", ROOT)):
        (tmp_path / name).mkdir()
        r = run(at, str(ROOT / "tests" / "stamp_all.py"), str(tmp_path / name))
        assert r.returncode == 0, r.stderr[-2000:]
        assert Path(r.stdout.strip()).parent == (at / "validpay").resolve()
        # (The file's own /ID may differ from one run to the next.)
        made[name] = {p.name: re.sub(rb"/ID\s*\[[^\]]*\]", b"", p.read_bytes()) for p in (tmp_path / name).iterdir()}
    assert len(made["now"]) == 96 and made["now"].keys() == made["before"].keys()
    assert [n for n in sorted(made["now"]) if made["now"][n] != made["before"][n]] == []
