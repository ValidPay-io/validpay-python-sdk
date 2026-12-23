"""Pages of a PDF can share their drawing: the whole list of its steps, or a piece of it.

pypdf writes the drawing of a stamped page in the place of the page's own, and empties
the pieces. The stamp would come out on the other page too, or that page would lose what
it shows. So a page that shares its drawing gets one of its own before it is stamped.
"""

from __future__ import annotations

from typing import Any, Iterable, Set


def _places(page: Any) -> Set[int]:
    """The objects a page's drawing lies in: its one piece, or its list and the pieces."""
    place = dict.get(page, "/Contents")
    found = place.get_object() if place is not None else None
    places = [place, *(found if isinstance(found, list) else [])]
    return {ref.idnum for ref in places if hasattr(ref, "idnum")}


def give_its_own_drawing(page: Any, others: Iterable[Any]) -> None:
    """``page`` is a page of a ``pypdf.PdfWriter``, the ``others`` are those beside it.
    One that shares nothing stays as it is."""
    from pypdf.generic import DecodedStreamObject, NameObject, StreamObject

    places = _places(page)
    if not any(places & _places(other) for other in others):
        return
    found = page["/Contents"]
    pieces = [piece.get_object() for piece in (found if isinstance(found, list) else [found])]
    own = DecodedStreamObject()
    # A space behind each piece, no line feed: viewers put no line end between them, so a
    # comment at a piece's end runs on into the next.
    own.set_data(b"".join(piece.get_data() + b" " for piece in pieces if isinstance(piece, StreamObject)))
    page[NameObject("/Contents")] = own
