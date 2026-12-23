"""What a page's own drawing leaves open, read by the same rule as on ValidPay's
website, in its API and in the Node SDK (there: src/leftOpen.ts). The drawings of
tests/pages-left-open.json hold this kit to the same answers.

A PDF page is drawn by a list of steps. ``q`` keeps the state of the pen (how far it
is moved, turned and scaled, what it is clipped to), ``Q`` goes back to the state kept
last. pypdf draws a stamp after the page's own steps, and puts those between a ``q``
and a ``Q`` of its own: whatever they changed is gone when the stamp is drawn. That
holds only for a page that closes what it opens and nothing more:

- With a ``q`` left open, pypdf's ``Q`` closes the page's and not its own, and the
  stamp is drawn in the state the page left: elsewhere, in another size, or clipped
  away. Such a page gets the closings it lacks.
- A ``Q`` with nothing to close is passed over when the page is shown. Behind pypdf's
  ``q`` it has something to close: the page's own lines move, and the stamp can move
  with them. Such a ``Q`` is taken out, but only when every word of the drawing was
  understood: some programs write two steps without a space ("fq").
- A comment without a line end takes in whatever comes next.

Viewers show such pages without a word. With this they look as they did, and the stamp
lands where it lands on any other page.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, List, NamedTuple, Set

# A word ends at a space or at one of these marks.
_SPACE = rb"\x00\t\n\x0c\r "
_WORD = rb"[^" + _SPACE + rb"()<>\[\]{}/%]"

#: The next thing that counts. Numbers, spaces and closing marks are passed over (not
#: more than 99 at once: the pattern remembers each).
_NEXT = re.compile(
    rb"(?:[" + _SPACE + rb")>\[\]{}]+|[0-9.+-]+(?!" + _WORD + rb")){0,99}"
    rb"(?P<thing>%[^\r\n]*|\(|<<|<[^>]*|/" + _WORD + rb"*|" + _WORD + rb"+|\Z)"
)
_IN_TEXT = re.compile(rb"\\.|[()]", re.DOTALL)

#: The end of the dots of a picture that is written into the drawing itself. They can
#: be any bytes, so it is found as pdf.js finds it: an EI with only text behind it.
_END_OF_DOTS = re.compile(
    rb"EI(?=\Z|[" + _SPACE + rb"](?:[" + _SPACE + rb"!-~]{15}|[" + _SPACE + rb"!-~]{0,14}\Z))"
)

#: Every step a drawing can have (ISO 32000-1, table A.1), and the words that are values.
_KNOWN = frozenset(
    b"b B b* B* BDC BI BMC BT BX c cm CS cs d d0 d1 Do DP EI EMC ET EX f F f* G g gs h i "
    b"ID j J K k l m M MP n q Q re RG rg ri s S SC sc SCN scn sh T* Tc Td TD Tf Tj TJ TL "
    b"Tm Tr Ts Tw Tz v w W W* y ' \" true false null".split()
)


class LeftOpen(NamedTuple):
    """What the drawing of a page leaves open."""

    #: How many ``q`` it never closes.
    open: int
    #: Where each ``Q`` stands that has nothing to close (none when a word was not understood).
    stray: List[int]
    #: Whether it ends inside a comment.
    comment: bool


def _past_text(drawing: bytes, at: int) -> int:
    """Past the (text) that begins at ``at``, with the brackets inside it."""
    depth = 0
    for mark in _IN_TEXT.finditer(drawing, at):
        depth += {b"(": 1, b")": -1}.get(mark[0], 0)
        if depth == 0:
            return mark.end()
    return len(drawing)


def left_open(drawing: bytes) -> LeftOpen:
    """Raises ``ValueError`` for a picture without an end."""
    opened, stray, comment, understood = 0, [], False, True
    picture, letters = False, False  # From its BI to its dots; whether those are written as letters.
    at = 0
    while at < len(drawing):
        found = _NEXT.match(drawing, at)
        assert found is not None  # It takes any byte.
        thing, at = found["thing"], found.end()
        if thing == b"q":
            opened += 1
        elif thing == b"Q" and opened > 0:
            opened -= 1
        elif thing == b"Q":
            stray.append(found.start("thing"))
        elif thing[:1] == b"%":
            comment = at == len(drawing)
        elif thing == b"(":
            at = _past_text(drawing, at - 1)
        elif thing == b"BI":
            picture, letters = True, False
        elif picture and thing in (b"/A85", b"/ASCII85Decode"):
            letters = True
        elif picture and thing == b"ID":
            if letters:  # They end at a "~"; an EI before it is none.
                at = drawing.find(b"~", at)
            end = _END_OF_DOTS.search(drawing, at) if at >= 0 else None
            if end is None:
                raise ValueError("a picture without an end")
            picture, at = False, end.end()
        elif thing[:1] in (b"", b"<", b"/") or thing in _KNOWN or not thing.strip(b"0123456789.+-"):
            pass  # The end, a text of numbers, a list, a name, a step that opens nothing, a number.
        else:
            understood = False
            opened += thing.count(b"q")  # Each may be a save.
    return LeftOpen(opened, stray if understood else [], comment)


def _places(page: Any) -> Set[int]:
    """The objects a page's drawing lies in: its one piece, or its list and the pieces."""
    place = dict.get(page, "/Contents")
    found = place.get_object() if place is not None else None
    places = [place, *(found if isinstance(found, list) else [])]
    return {ref.idnum for ref in places if hasattr(ref, "idnum")}


def close_what_is_left_open(page: Any, others: Iterable[Any]) -> None:
    """Make ``page`` (of a ``pypdf.PdfWriter``) close what it opens, before a stamp is
    merged into it, and nothing more. An ordinary page stays as it is.

    When one of the ``others`` has the same drawing, or a piece of it, the page gets a
    copy of its own: pypdf writes the merged drawing in the place of the page's and
    empties the pieces, so the stamp would come out on both pages, or the other one
    would lose what it shows.
    """
    from pypdf.generic import DecodedStreamObject, NameObject, StreamObject

    try:
        found = page["/Contents"]
        pieces = [piece.get_object() for piece in (found if isinstance(found, list) else [found])]
        steps = [piece.get_data() for piece in pieces if isinstance(piece, StreamObject)]
        # Viewers put no line end between the pieces: a comment at a piece's end runs on
        # into the next. A space behind each, no line feed.
        drawing = b"".join(piece + b" " for piece in steps)
        left = left_open(drawing)
    except Exception:  # no drawing, or it cannot be read here: it stays as it is
        return
    # pypdf does put a line end there: such a comment would end too early.
    last_line = (piece[max(piece.rfind(b"\r"), piece.rfind(b"\n")) + 1 :] for piece in steps[:-1])
    runs_on = any(b"%" in line for line in last_line)
    places = _places(page)
    shared = any(places & _places(other) for other in others)
    if not (shared or runs_on or left.open or left.stray or left.comment):
        return
    closed = bytearray(drawing)
    for at in left.stray:
        closed[at] = ord(" ")
    own = DecodedStreamObject()
    own.set_data(bytes(closed) + b"\n" + b"Q\n" * left.open)
    page[NameObject("/Contents")] = own
