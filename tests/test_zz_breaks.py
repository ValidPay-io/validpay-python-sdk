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
A, B, L = "validpay/_page_as_seen.py", "validpay/pdf.py", "validpay/_left_open.py"
TURN = "return int(turn) % 360 if turn % 90 == 0 else 0"
UNIT = "return unit if unit > 0 and math.isfinite(unit * longest) else 1.0"
CLOSE = "    close_what_is_left_open(page, (writer.pages[i] for i in range(page_count) if i != idx))\n"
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
    "a place off the page is drawn": [(B, "    if (\n        rect.x < -_LAST_DIGIT_PT\n", "    if False and (\n        rect.x < -_LAST_DIGIT_PT\n")],
    # What a page leaves open, and what pages share.
    "the page is not made to close anything": [(B, CLOSE, "")],
    "one closing, however many are lacking": [(L, 'b"Q\\n" * left.open', 'b"Q\\n" * min(left.open, 1)')],
    "a restore too many stays": [(L, '        closed[at] = ord(" ")\n', "        pass\n")],
    "a comment at the drawing's end is not looked at": [(L, " or left.comment):", "):")],
    "a comment at a piece's end is not looked at": [(L, 'runs_on = any(b"%" in line for line in last_line)', "runs_on = False")],
    "the pieces are joined with a line end": [(L, 'b"".join(piece + b" " for piece in steps)', 'b"".join(piece + b"\\n" for piece in steps)')],
    "the other pages are not looked at": [(L, "shared = any(places & _places(other) for other in others)", "shared = False")],
    "a page with the same list is seen, one with the same piece is not": [(L, "places = [place, *(found if isinstance(found, list) else [])]", "places = [place]")],
    "a drawing that cannot be read breaks the stamp off": [(L, "    except Exception:  # no drawing, or it cannot be read here", "    except KeyError:  # no drawing, or it cannot be read here")],
    "every page gets a drawing of its own": [(L, "    if not (shared or runs_on or left.open or left.stray or left.comment):\n        return\n", "")],
    "a word nobody knows: restores are taken out all the same": [(L, "stray if understood else []", "stray")],
    "a save inside a word is not counted": [(L, '            opened += thing.count(b"q")  # Each may be a save.\n', "")],
    "a text is not passed over": [(L, "            at = _past_text(drawing, at - 1)\n", "            pass\n")],
    "a bracket behind a backslash counts": [(L, 'rb"\\\\.|[()]"', 'rb"[()]"')],
    "any EI ends a picture": [(L, "end = _END_OF_DOTS.search(drawing, at) if at >= 0 else None", 'end = re.compile(b"EI").search(drawing, at) if at >= 0 else None')],
    "dots written as letters are read as any bytes": [(L, '                at = drawing.find(b"~", at)\n', "                pass\n")],
    "a hundredth number in a row is a word nobody knows": [(L, ' or not thing.strip(b"0123456789.+-")', "")],
}


def run(at, *args):
    env = {**os.environ, "PYTHONPATH": str(at), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, *args], cwd=at, env=env, capture_output=True, text=True, timeout=300)


def its_tests_on_a_copy(tmp_path, edits):
    at = tmp_path / "kit"
    shutil.copytree(ROOT, at, ignore=shutil.ignore_patterns(".git", ".venv", "venv", "*.egg-info", "__pycache__", "old_kit", "test_zz_breaks.py"))
    for name, old, new in edits:
        text = (at / name).read_text(encoding="utf-8")
        assert text.count(old) == 1, (name, text.count(old), old)
        (at / name).write_text(text.replace(old, new), encoding="utf-8")
    return run(at, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "tests/test_page_as_seen.py")


def test_control_the_copy_itself_is_green_and_nothing_is_skipped(tmp_path):
    r = its_tests_on_a_copy(tmp_path, [])
    assert r.returncode == 0, r.stdout[-2000:]
    assert re.search(r"\d+ passed", r.stdout) and "skipped" not in r.stdout, r.stdout[-300:]


@pytest.mark.parametrize("name", BREAKS)
def test_a_breakage_is_noticed(tmp_path, name):
    r = its_tests_on_a_copy(tmp_path, BREAKS[name])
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
