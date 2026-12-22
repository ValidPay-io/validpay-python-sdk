"""The one line under every QR the kit stamps: ``verify.keyhalve.com``, where
every scan goes. Fixed text; there is no option to change it.

The same rule as the website's and the Node SDK's (``src/qrCaption.ts``), so a
document stamped here looks like one stamped there: Helvetica, the QR's ink,
8% of the QR's width and never under 6, centred under the QR, its baseline
(2 + its size) below it. And, for the places a QR can be put:

- the line slides sideways to stay whole on the page when the QR sits against
  a side (a small QR's line is wider than the QR);
- when the QR sits so low that no line fits under it, the line goes just above
  the QR instead; when it fits neither under nor above (a page hardly taller
  than the QR), it is left out. It is never drawn over the QR.

Only the line is placed here: the QR and its spot are unchanged by it. Pure
arithmetic, no dependencies.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Optional

QR_CAPTION = "verify.keyhalve.com"

#: Between the QR and its line, and the least room kept to a page edge.
QR_CAPTION_GAP = 2.0


@dataclass(frozen=True)
class CaptionSpot:
    """Where the line goes. ``baseline`` is measured DOWN from the page's top."""

    x: float
    baseline: float
    where: str  # "under" | "over"


def qr_caption_size(qr_size: float) -> float:
    """The line's size under a QR ``qr_size`` wide: 8% of it, never under 6."""
    # Halves round up, as in the Node SDK (Python's round() goes to even).
    return max(6.0, math.floor(qr_size * 0.08 * 10 + 0.5) / 10)


def place_qr_caption(
    page_width: float,
    page_height: float,
    *,
    left: float,
    top: float,
    qr_size: float,
    font_size: float,
    width: float,
    ascent: float,
    descent: float,
    prefer: str = "under",
) -> Optional[CaptionSpot]:
    """Where the line goes, in top-down coordinates; None when it fits whole
    nowhere.

    ``left``, ``top`` and ``qr_size`` are the QR's square as drawn; ``width``,
    ``ascent`` and ``descent`` (positive) measure the line at ``font_size``.

    ``prefer="over"`` puts the line above the QR when it fits there (the
    website's, the API's and the Node kit's rule of Dec 22, "caption strip
    clear": where a stamper chose the QR's spot and the page's ink fills the
    strip under it). The default "under" is the rule as before.
    """
    gap = QR_CAPTION_GAP
    if width > page_width - 2 * gap:
        return None
    centred = left + (qr_size - width) / 2
    x = min(max(centred, gap), page_width - gap - width)
    under = top + qr_size + gap + font_size
    fits_under = under + descent <= page_height - gap
    over = top - gap - descent
    fits_over = over - ascent >= gap
    if prefer == "over" and fits_over:
        return CaptionSpot(x, over, "over")
    if fits_under:
        return CaptionSpot(x, under, "under")
    if fits_over:
        return CaptionSpot(x, over, "over")
    return None
