"""A PDF page as its reader sees it. ValidPay's website and API and the Node SDK
stamp by the same rule, so a QR lands on the same spot wherever it is stamped;
the pages of tests/pages-as-seen.json hold this kit to it.

A page can say how it is to be shown: only a part of its sheet (/CropBox, what
"crop" in a PDF program writes), turned (/Rotate), in a unit of its own
(/UserUnit); and its sheet can begin elsewhere than at 0,0. Every viewer follows
that. pypdf merges on the sheet as it lies, and its ``mediabox`` is the whole
sheet. So the stamp is made for the page as shown, and the matrix lays it on the
sheet.

Which part is shown is decided as pdf.js decides it, for broken pages too: a crop
that is no rectangle, is empty or misses the sheet counts as none, and one larger
than the sheet ends at the sheet's edges. (An entry that is null counts as left
out, as the PDF standard has it: what the file says for all its pages holds then.
pdf.js takes it for a broken one.)
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Optional, Tuple

#: A page's box: left, bottom, right, top.
_Box = Tuple[float, float, float, float]

#: A PDF matrix: a, b, c, d, e, f.
_Matrix = Tuple[float, float, float, float, float, float]

#: The sheet of a page that names none: US Letter.
_LETTER: _Box = (0.0, 0.0, 612.0, 792.0)


@dataclass(frozen=True)
class PageAsSeen:
    """The page as shown, in points."""

    width: float
    height: float
    #: Takes a spot of the page as shown (from the left and from the BOTTOM, in
    #: points) to its place on the sheet.
    matrix: _Matrix

    @property
    def lies_as_shown(self) -> bool:
        """Whether a spot of the page as shown is the same spot of the sheet."""
        return self.matrix == (1, 0, 0, 1, 0, 0)


def _number(value: Any) -> float:
    value = value.get_object() if hasattr(value, "get_object") else value
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("not a number")
    return float(value)


def _said(page: Any, name: str) -> Any:
    """What the page says of itself, or its branch of the file for all pages in it.
    Raises when nobody says anything."""
    from pypdf.generic import NullObject

    for _ in range(100):  # A file whose branches turn back on themselves is no reason to stay here.
        value = page[name] if name in page else None
        if value is not None and not isinstance(value, NullObject):
            return value
        page = page["/Parent"]
    raise KeyError(name)


def _box(page: Any, name: str) -> Optional[_Box]:
    """A box as the page gives it, its corners put in order; None when it is
    missing, broken or empty."""
    try:
        x0, y0, x1, y1 = (_number(value) for value in _said(page, name))
    except Exception:  # none, or not four numbers
        return None
    box = (min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1))
    return box if box[0] < box[2] and box[1] < box[3] else None


def _shown_box(page: Any) -> _Box:
    """The part of the sheet that is shown."""
    sheet = _box(page, "/MediaBox") or _LETTER
    crop = _box(page, "/CropBox") or sheet
    both = (max(sheet[0], crop[0]), max(sheet[1], crop[1]), min(sheet[2], crop[2]), min(sheet[3], crop[3]))
    return both if both[0] < both[2] and both[1] < both[3] else sheet


def _turn(page: Any) -> int:
    """How far the page is turned when shown, clockwise: 0, 90, 180 or 270."""
    try:
        turn = _number(_said(page, "/Rotate"))
    except Exception:  # none, or not a number
        return 0
    return int(turn) % 360 if turn % 90 == 0 else 0


def _unit(page: Any, longest: float) -> float:
    """The page's own unit in points: 1 unless it says otherwise, and 1 for a unit so
    large that the page, ``longest`` units long, would have no size."""
    try:
        unit = _number(page["/UserUnit"])
    except Exception:  # none, or not a number
        return 1.0
    return unit if unit > 0 and math.isfinite(unit * longest) else 1.0


def page_as_seen(page: Any) -> PageAsSeen:
    """``page`` is a page of a ``pypdf.PdfReader``: it carries what the file
    says for all its pages too."""
    left, bottom, right, top = _shown_box(page)
    unit = _unit(page, max(right - left, top - bottom))
    width, height = (right - left) * unit, (top - bottom) * unit
    one = 1 / unit
    turn = _turn(page)
    if turn == 90:
        return PageAsSeen(height, width, (0, one, -one, 0, right, bottom))
    if turn == 180:
        return PageAsSeen(width, height, (-one, 0, 0, -one, right, top))
    if turn == 270:
        return PageAsSeen(height, width, (0, -one, one, 0, left, top))
    return PageAsSeen(width, height, (one, 0, 0, one, left, bottom))
