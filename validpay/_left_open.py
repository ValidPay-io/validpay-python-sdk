"""What a page's own drawing leaves open, by the same rule as on ValidPay's website, in
its API and in the Node SDK (there: src/leftOpen.ts). The drawings of
tests/pages-left-open.json hold this kit to the same answers.

A PDF page is drawn by a list of steps. ``q`` keeps the state of the pen (how far it is
moved, turned and scaled, what it is clipped to, how opaque it draws), ``Q`` goes back to
the state kept last. What is added to a page is drawn after those steps, so pypdf puts the
page's own ones between a ``q`` and a ``Q`` of its own: whatever they changed is gone when
the stamp is drawn. That holds only for a page that closes what it opens and nothing more:

- With a ``q`` left open, pypdf's ``Q`` closes the page's and not its own, and the stamp is
  drawn in the state the page left: elsewhere, in another size, or clipped away. Such a
  page is to get the closings it lacks, behind its own steps.
- With a layer left open (BDC), the stamp belongs to it: where the layer is switched off,
  the stamp is not shown. And the standard allows no picture inside a text left open (BT).
  Such a page is to get their ends.
- A shape that has begun, and that no step has painted or dropped, goes into the next one:
  into the box that pypdf clips the stamp to, and the stamp can be cut away. Such a page is
  to get the step that drops it (``n``).
- A comment with no line end behind it, a (text) or a [list] that never ends take in
  whatever is added next, pypdf's ``Q`` first of all. Such a page is to get the end it
  lacks.
- A ``Q`` with nothing to close is passed over when the page is shown. Behind pypdf's ``q``
  it has something to close: the page goes back to its beginning in the middle of its
  drawing, its own lines move, and the stamp can move with them. Such a ``Q`` is to be
  taken out.

Taking a ``Q`` out is the only change to a page's own steps, and it is never made on a
guess: only when every word and every bracket was understood. Some programs write two steps
without a space ("fq"), and viewers do not agree on what that is; where a picture written
into the drawing (BI) ends, each viewer guesses in its own way; where two pieces of a
drawing meet without a space, one viewer reads one word and another two; and a ``Q`` throws
away what stands unused in front of it ("7 Q"), which without the ``Q`` would go to the
next step. Such a page gets closings only: one too many does no harm, one taken away can.

Viewers show such pages without a word. With this they look as they did, and the stamp
lands where it lands on any other page. A page that closes what it opens (nearly every one)
needs nothing.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from typing import List, NamedTuple, Optional, Sequence

_SPACE = b"\x00\t\n\x0c\r "
_MARKS = rb"()<>\[\]{}/%"
_WORD = rb"[^" + re.escape(_SPACE) + _MARKS + rb"]"

#: The next thing of a drawing: some numbers (not more than 99 at once: the pattern
#: remembers each), or one text without a bracket or backslash in it, or one other word,
#: mark or comment; nothing at its end.
_NEXT = re.compile(
    rb"[" + re.escape(_SPACE) + rb"]*(?:"
    rb"(?P<numbers>(?:[0-9.+-]+(?!" + _WORD + rb")[" + re.escape(_SPACE) + rb"]*){1,99})"
    rb"|(?P<thing>\([^()\\]*\)|%[^\r\n]*|<<|>>|[()<>\[\]{}]|/" + _WORD + rb"*|" + _WORD + rb"+|\Z))"
)
_IN_TEXT = re.compile(rb"\\.|[()]", re.DOTALL)

#: The dots of a picture that is written into the drawing itself can be any bytes, so their
#: end is a guess, here one close to pdf.js's: an EI, a space, nothing but text behind it.
_END_OF_DOTS = re.compile(rb"EI(?=[ \n\r])")
_TEXT_BEHIND = re.compile(rb"(?:[ \n\r!-\x7f]|\x00(?!\x00))*")

#: Every step a drawing can have (ISO 32000-1, table A.1), and the words that are values.
_STEPS = frozenset(
    b"b B b* B* BDC BI BMC BT BX c cm CS cs d d0 d1 Do DP EI EMC ET EX f F f* G g gs h i "
    b"ID j J K k l m M MP n q Q re RG rg ri s S SC sc SCN scn sh T* Tc Td TD Tf Tj TJ TL "
    b"Tm Tr Ts Tw Tz v w W W* y ' \"".split()
)
_VALUES = frozenset((b"true", b"false", b"null"))
#: What a shape is made of, and what paints it or drops it. (A W between them does neither.)
_SHAPES = frozenset(b"m l c v y h re".split())
_PAINTS = frozenset(b"S s f F f* B B* b b* n".split())

#: No real drawing has lists in lists in lists beyond this.
_DEEPEST_LIST = 100
#: Nor does one leave more open than this.
_MOST_LEFT_OPEN = 1_000


class LeftOpen(NamedTuple):
    #: Where in each piece a ``Q`` stands that has nothing to close (none when anything
    #: was not understood).
    stray: List[List[int]]
    #: What is to be put behind the drawing: nothing, for nearly every page.
    closings: bytes


def _past_dots(drawing: bytes, at: int) -> int:
    for found in _END_OF_DOTS.finditer(drawing, at):
        if _TEXT_BEHIND.fullmatch(drawing, found.end(), min(found.end() + 16, len(drawing))):
            return found.end()
    raise ValueError("a picture without an end")


def left_open(pieces: Sequence[bytes]) -> LeftOpen:
    """For a page's drawing, unpacked, in the pieces it lies in. Raises ``ValueError`` for
    one that cannot be read, or that leaves more open than any real one does."""
    understood = True
    # Viewers put a space between two pieces, or nothing, and no line end: a comment at the
    # end of one runs on into the next.
    starts: List[int] = []
    seams: List[int] = []  # Where two of them meet without a space of their own.
    length, last = 0, b" "
    for piece in pieces:
        if piece and last not in _SPACE and piece[:1] not in _SPACE:
            seams.append(length - 1)
        starts.append(length)
        length += len(piece) + 1
        last = piece[-1:] or last
    drawing = b"".join(piece + b" " for piece in pieces)
    is_seam = frozenset(seams).__contains__

    opened = 0  # Each q that has no Q so far.
    layers = 0  # Each BDC and BMC that has no EMC so far.
    in_text = False  # Behind a BT that has no ET so far.
    shape = False  # One has begun that no step has painted or dropped so far.
    stray: List[int] = []
    ends: List[bytes] = []  # What ends each text and list that has begun and not ended.
    comment = False
    letters: Optional[bool] = None  # From a picture's BI to its dots: are they written as letters?
    given = False  # A number, name, value, text or list that no step has used so far.
    is_name = False  # The last word is one.
    at = 0
    while True:
        found = _NEXT.match(drawing, at)
        assert found is not None  # It takes any byte.
        was, at, thing = at, found.end(), found["thing"]
        # (A seam in the middle of a text or a comment is no matter.)
        if seams and bisect_left(seams, at if thing is None else found.start("thing")) > bisect_left(seams, was):
            understood = False
        if thing == b"":
            break
        if len(ends) > _DEEPEST_LIST:
            raise ValueError("lists without an end")
        if thing is None:  # Numbers.
            given, is_name = True, False
            continue
        first = thing[:1]
        if first == b"%":
            comment = at == len(drawing)
            continue
        unused, given = given, True
        is_name = first == b"/"
        if first == b"(" and thing != b"(":
            pass  # A whole text.
        elif first == b"(":
            depth = 1  # A text can have brackets in it.
            for mark in _IN_TEXT.finditer(drawing, at):
                depth += {b"(": 1, b")": -1}.get(mark[0], 0)
                if is_seam(mark.end() - 1):
                    understood = False  # A backslash takes the sign behind it, and which one that is they do not agree.
                if depth == 0:
                    at = mark.end()
                    break
            else:
                ends.append(b")" * depth)
                at = len(drawing)
        elif thing == b"<":  # A text written in numbers.
            at = drawing.find(b">", at) + 1
            if at == 0:
                ends.append(b">")
                at = len(drawing)
        elif thing == b"<<":
            ends.append(b">>")
        elif first == b"[":
            ends.append(b"]")
        elif first in b")>]{}":
            if not ends or ends.pop() != thing:
                understood = False
        elif is_name:
            # Chrome ends a name at a byte 80 or FF, which it takes for a space; pdf.js reads on.
            if not thing.isascii():
                understood = False
            if letters is not None and thing in (b"/A85", b"/ASCII85Decode"):
                letters = True
        elif thing not in _VALUES:
            given = False
            if thing not in _STEPS or ends:
                # No step, or one inside a list: what some viewers take for a save and others do not.
                understood = False
                opened += thing.count(b"q")
            elif thing == b"q":
                opened += 1
            elif thing in (b"BDC", b"BMC"):
                layers += 1
            elif thing == b"EMC":
                layers = max(0, layers - 1)
            elif thing in (b"BT", b"ET"):
                in_text = thing == b"BT"
            elif thing in _SHAPES:
                shape = True
            elif thing in _PAINTS:
                shape = False
            elif thing == b"Q" and opened > 0:
                opened -= 1
            elif thing == b"Q" and unused:
                understood = False
            elif thing == b"Q":
                stray.append(found.start("thing"))
            elif thing == b"BI":
                understood = False
                letters = False
            elif thing == b"ID" and letters is not None:
                if letters:  # They end at a "~"; an EI among them is none.
                    at = drawing.find(b"~", at)
                at = _past_dots(drawing, at if at >= 0 else len(drawing))
                letters = None
    # (A <<list of names and values>> may lack more than its end: a value.)
    missing = [] if b">>" in ends else ends[::-1]
    if opened + layers + sum(map(len, missing)) > _MOST_LEFT_OPEN:
        raise ValueError("more left open than any real drawing leaves")
    # A ")" stands behind a "%", each on a line of its own: the "%" is one more letter in a
    # text that is open, and where none is (a viewer can have found the end of a picture
    # elsewhere), the line is a comment. A "]" and a ">" with nothing to close are passed over.
    closed = b"".join(b"%)\n" * len(end) if end[:1] == b")" else end + b"\n" for end in missing)
    lacks = closed + (b"ET\n" if in_text else b"") + (b"n\n" if shape else b"")
    lacks += b"EMC\n" * layers + b"Q\n" * opened
    runs_on = last not in _SPACE and (is_name or not understood)
    closings = b"\n" + lacks if comment or runs_on or lacks else b""
    in_pieces: List[List[int]] = [[] for _ in pieces]
    n = 0
    for place in stray if understood else ():
        while n + 1 < len(starts) and starts[n + 1] <= place:
            n += 1
        in_pieces[n].append(place - starts[n])
    return LeftOpen(in_pieces, closings)
