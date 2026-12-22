"""R1 (2026-12-22): platform vouching (on_behalf_of) on every Python seal.

The Python kit has no reserve->commit seal (no ``seal_document``): every seal
it makes is the one call to POST /v1/intent, built in ``_seal_end_cell``. That
body has carried ``on_behalf_of`` since June 19 for ``create_intent``,
``create_end_cell_intent`` and ``create_file_intent``; ``create_bound_intent``
(the seal with a picture-hash of a zone of the paper) could not vouch. R1 gives
it the same ``on_behalf_of``.

What must hold, on each seal:
  * with ``on_behalf_of`` the body carries exactly it;
  * without it the body is byte for byte the body the launch head
    (fix/b3-kit-launch-2026-12-06, e017288) sends: the randomness is fixed and
    the body's sha256 is compared with the one read on e017288.
"""

from __future__ import annotations

import hashlib
import io
import itertools
import json
from typing import Any, List

import pytest

import validpay.crypto as vcrypto
from validpay import ValidPayClient

SMITH = {"ref": "cust-0042", "name": "Smith Properties"}


class _FakeResponse:
    def __init__(self, status_code: int, body: Any):
        self.status_code = status_code
        self.text = json.dumps(body) if body is not None else ""
        self.ok = 200 <= status_code < 300


class _FakeSession:
    """Records every request and answers each with a sealed intent."""

    def __init__(self) -> None:
        self.calls: List[dict] = []

    def request(self, method, url, headers=None, data=None, timeout=None):
        self.calls.append({"method": method, "url": url, "data": data})
        return _FakeResponse(201, {"retrieval_id": "vp_r1vouch", "status": "active", "qr_mac": "AbCd12-_"})


def _image() -> bytes:
    """A small deterministic grayscale PNG for the picture hash."""
    from PIL import Image

    img = Image.new("L", (64, 64))
    img.putdata([((x * 7 + y * 13) % 256) for y in range(64) for x in range(64)])
    out = io.BytesIO()
    img.save(out, format="PNG")
    return out.getvalue()


SEALS = {
    "create_intent": lambda c, **kw: c.create_intent("lease", {"a": 1}, **kw),
    "create_end_cell_intent": lambda c, **kw: c.create_end_cell_intent("lease", {"a": 1}, **kw),
    "create_file_intent": lambda c, **kw: c.create_file_intent(
        "lease", b"%PDF-1.4 r1 vouching", file_name="lease.pdf", file_content_type="application/pdf", **kw
    ),
    "create_bound_intent": lambda c, **kw: c.create_bound_intent("check", {"amount": 100}, _image(), **kw),
}

# sha256 of the exact body each seal sent on the launch head e017288, with the
# fixed randomness below and no on_behalf_of (read 2026-12-22 before R1's change).
LAUNCH_HEAD_BODY_SHA256 = {
    "create_intent": "d185d56058a4639310f55559e801fa1f95c4a77705736a955a2052be553b5318",
    "create_end_cell_intent": "d185d56058a4639310f55559e801fa1f95c4a77705736a955a2052be553b5318",
    "create_file_intent": "93c4854d0f11157d199df34043698690b28a8d292bfb441fcb3f7468d24f4ff5",
    "create_bound_intent": "c97206bc950c7b242f63448eaf612aa6e998b4129c3d3d8e32d6a8fc64328075",
}


@pytest.fixture
def fixed_randomness(monkeypatch):
    """Every os.urandom call in the kit's crypto gives known bytes."""
    counter = itertools.count()

    def fake_urandom(n: int) -> bytes:
        i = next(counter)
        return bytes(((i * 31 + j * 7 + 1) % 256) for j in range(n))

    monkeypatch.setattr(vcrypto.os, "urandom", fake_urandom)


def _seal(name: str, **kw) -> str:
    session = _FakeSession()
    client = ValidPayClient(api_key="test_key", base_url="https://api.example.test", session=session)
    SEALS[name](client, **kw)
    posts = [c for c in session.calls if c["method"] == "POST"]
    assert len(posts) == 1 and posts[0]["url"].endswith("/v1/intent")
    return posts[0]["data"]


@pytest.mark.parametrize("name", list(SEALS))
def test_with_on_behalf_of_the_body_carries_it(name):
    body = json.loads(_seal(name, on_behalf_of=SMITH))
    assert body["on_behalf_of"] == SMITH


@pytest.mark.parametrize("name", list(SEALS))
def test_without_on_behalf_of_the_body_is_the_launch_heads_byte_for_byte(name, fixed_randomness):
    data = _seal(name)
    assert "on_behalf_of" not in json.loads(data)
    assert hashlib.sha256(data.encode("utf-8")).hexdigest() == LAUNCH_HEAD_BODY_SHA256[name]
