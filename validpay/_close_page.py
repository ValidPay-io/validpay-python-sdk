"""A page is made to close what its own drawing leaves open, before a stamp is merged into
it (_left_open.py says why), as on ValidPay's website, in its API and in the Node SDK.
"""

from __future__ import annotations

import base64
import zlib
from typing import Any, List, Tuple

from ._left_open import left_open

#: A page's drawing is read up to this size, unpacked: about a second. A larger one is
#: stamped as it is. (A page of text has some 0.05 MB of drawing.)
_MOST_BYTES = 4 * 1024 * 1024
#: Each piece counts as this much at least: a list can name one small piece many thousand times.
_LEAST_A_PIECE = 1024
_ASCII85, _HEX, _FLATE = "/ASCII85Decode", "/ASCIIHexDecode", "/FlateDecode"
_SPACES = b" \t\n\r\x00\x0c"


def _as_it_lies(piece: Any) -> bytes:
    """The bytes of a piece as they lie in the file, packed or not."""
    from pypdf.generic import StreamObject

    return StreamObject.get_data(piece)


def _letters_read(packing: str, letters: bytes) -> bytes:
    """What was written down as letters; they end at a mark of their own."""
    if packing == _ASCII85:
        return base64.a85decode(letters.split(b"~")[0], ignorechars=_SPACES)
    digits = letters.split(b">")[0].translate(None, _SPACES)
    return bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode("ascii"))


def _says(piece: Any, key: str) -> Any:
    """What a piece says of itself under ``key``; a null says nothing."""
    from pypdf.generic import NullObject

    said = piece[key] if key in piece else None
    return None if isinstance(said, NullObject) else said


def _unpacked(piece: Any, left: int) -> Tuple[bytes, bool]:
    """One piece of a page's drawing, and whether it is known to have come out as it went in:
    a check sum says so, and letters have none of their own. One that is cut off, or whose
    check sum is wrong, is read as far as it goes, as pypdf and viewers do. Raises where it
    is packed in another way or with parameters (F and DP are their short names), or
    damaged; and unpacks no more than ``left``, what is still read of the page."""
    from pypdf.generic import StreamObject

    if not isinstance(piece, StreamObject) or any(
        _says(piece, key) is not None for key in ("/DecodeParms", "/DP", "/F")
    ):
        raise ValueError("packed in a way that is not read here")
    said = _says(piece, "/Filter") or []
    packings = [str(name.get_object()) for name in (said if isinstance(said, list) else [said])]
    steps = _as_it_lies(piece)
    if len(steps) > left:
        raise ValueError("a drawing too large to be read here")
    exact = packings[:1] not in ([_ASCII85], [_HEX])
    if not exact:
        steps = _letters_read(packings.pop(0), steps)
    if packings == [_FLATE]:
        # Nobody draws a piece that does not begin as this packing does, or asks for a dictionary.
        method, check = steps[:2] if len(steps) > 1 else (0, 0)
        if method % 16 != 8 or (method * 256 + check) % 31 != 0 or check & 32:
            raise ValueError("a drawing that nobody unpacks")
        # Without its first two bytes: then the check sum behind it is left to us.
        flate = zlib.decompressobj(-zlib.MAX_WBITS)
        steps = flate.decompress(steps[2:], left)
        if not flate.eof and (flate.unconsumed_tail or len(steps) == left):
            raise ValueError("a drawing too large to be read here")
        exact = flate.unused_data[:4] == zlib.adler32(steps).to_bytes(4, "big")
    elif packings:
        raise ValueError("packed in a way that is not read here")
    return steps, exact


def close_what_is_left_open(page: Any) -> None:
    """Make ``page`` (of a ``pypdf.PdfWriter``) close what it opens, and nothing more. What
    it lacks is put behind its own steps; a ``Q`` with nothing to close becomes a space.
    A page that lacks nothing, or cannot be read here, stays as it is."""
    from pypdf.generic import DecodedStreamObject, NameObject

    pieces: List[bytes] = []
    exact: List[bool] = []
    try:
        found = page["/Contents"]
        left = _MOST_BYTES
        for ref in found if isinstance(found, list) else [found]:
            piece = ref.get_object()
            steps, is_exact = _unpacked(piece, left)
            left -= max(len(steps), len(_as_it_lies(piece)), _LEAST_A_PIECE)
            if left < 0:
                return
            pieces.append(steps)
            exact.append(is_exact)
        stray, closings = left_open(pieces)
    except Exception:  # No drawing, or it cannot be read here.
        return
    # A Q is taken out when it is known to have nothing to close, and that could stand in any
    # piece in front of it: all of them must have come out exactly.
    if not all(exact):
        stray = []
    # Viewers put no line end between two pieces, pypdf does: a comment that runs on into
    # the next piece would end there.
    runs_on = any(b"%" in piece[max(piece.rfind(b"\r"), piece.rfind(b"\n")) + 1 :] for piece in pieces[:-1])
    if not (closings or any(stray) or runs_on):
        return
    drawn = bytearray()
    for n, piece in enumerate(pieces):
        start = len(drawn)
        drawn += piece + b" "
        for at in stray[n] if stray else ():
            drawn[start + at] = ord(" ")
    own = DecodedStreamObject()
    own.set_data(bytes(drawn + closings))
    page[NameObject("/Contents")] = own
