"""Pages of a PDF can share their drawing: the whole list of its steps, or a piece of it.

pypdf writes the drawing of a stamped page in the place of the page's own, and empties
the pieces. The stamp would come out on the other page too, or that page would lose what
it shows. So a page that shares its drawing gets one of its own before it is stamped.
"""

from __future__ import annotations

from typing import Any, Iterable, Set

from .errors import ValidPayError

#: The most pieces of a drawing, and the most bytes of all of them unpacked: pypdf's own
#: bounds for a list of pieces, which is no list any more when they are joined here.
_MOST_PIECES = 10_000
_MOST_BYTES = 75_000_000


def _too_large() -> ValidPayError:
    return ValidPayError("invalid_argument", "This page's drawing is too large to stamp.")


def _places(page: Any) -> Set[int]:
    """The objects a page's drawing lies in: its one piece, or its list and the pieces."""
    place = dict.get(page, "/Contents")
    found = place.get_object() if place is not None else None
    places = [place, *(found if isinstance(found, list) else [])]
    return {ref.idnum for ref in places if hasattr(ref, "idnum")}


def give_its_own_drawing(page: Any, others: Iterable[Any]) -> None:
    """``page`` is a page of a ``pypdf.PdfWriter``, the ``others`` are those beside it.
    One that shares nothing stays as it is, unless its list holds what is no piece:
    pypdf cannot merge into that."""
    from pypdf.generic import DecodedStreamObject, NameObject, StreamObject

    places = _places(page)
    found = page.get("/Contents")
    found = found.get_object() if found is not None else None
    listed = found if isinstance(found, list) else [found]
    only_pieces = not isinstance(found, list) or all(hasattr(ref, "idnum") for ref in listed)
    if only_pieces and not any(places & _places(other) for other in others):
        return
    if len(listed) > _MOST_PIECES:
        raise _too_large()
    drawn = bytearray()
    for piece in (ref.get_object() for ref in listed):
        if isinstance(piece, StreamObject):
            # A space behind each piece, no line feed: viewers put no line end between
            # them, so a comment at a piece's end runs on into the next.
            drawn += piece.get_data() + b" "
            if len(drawn) > _MOST_BYTES:
                raise _too_large()
    own = DecodedStreamObject()
    own.set_data(bytes(drawn))
    page[NameObject("/Contents")] = own
