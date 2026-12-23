"""Every kit opens every kit's documents.

``documents_of_every_kit.json`` holds 39: the same thirteen, sealed by this kit,
the Node kit and the React Native kit, with document types outside ASCII and
dates with milliseconds. Each kit's tests hold the same file.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from validpay import ValidPayClient, ValidPayError, build_aad, decrypt, encrypt, generate_key, split_key

DOCUMENTS = json.loads((Path(__file__).parent / "documents_of_every_kit.json").read_text("utf-8"))


@pytest.mark.parametrize("d", DOCUMENTS, ids=lambda d: f"{d['sealed_by']}: {ascii(d['document_type'])} {d['valid_from']}")
def test_it_opens(d):
    aad = build_aad(d["document_type"], d["valid_from"], d["valid_until"])
    assert json.loads(decrypt(d["encrypted_payload"], d["key"], aad)) == {"n": 1}


def test_there_are_thirteen_of_each_kit():
    assert sorted(d["sealed_by"] for d in DOCUMENTS) == ["node"] * 13 + ["python"] * 13 + ["react-native"] * 13


def test_the_type_is_bound_as_its_own_letters():
    assert build_aad("Façade permit").encode() == b'{"document_type":"Fa\xc3\xa7ade permit","valid_from":null,"valid_until":null}'


@pytest.mark.parametrize(
    "iso, ms",
    [
        ("2038-03-23T09:21:20.444Z", 2152948880444),  # 2152948880443.9998 as a float
        ("2027-01-21T19:01:36.123567+00:00", 1800558096123),
    ],
)
def test_a_time_is_cut_to_its_millisecond_as_in_javascript(iso, ms):
    assert json.loads(build_aad("invoice", iso, iso)) == {"document_type": "invoice", "valid_from": ms, "valid_until": ms}


class _Session:
    def __init__(self, *answers):
        self.answers = list(answers)

    def request(self, *_args, **_kwargs):
        return self.answers.pop(0)


class _Answer:
    ok, status_code = True, 200

    def __init__(self, body):
        self.body, self.text = body, json.dumps(body)

    def json(self):
        return self.body


@pytest.mark.parametrize("document_type", ["permit \ud83d", "\ude00 permit", "\ud83d\ude00"], ids=ascii)
def test_half_of_a_character_in_the_type_is_refused_and_nothing_is_sent(document_type):
    # The API would keep U+FFFD in its place, and no kit could open the document.
    kit = ValidPayClient("k", session=_Session())  # type: ignore[arg-type]  # no answer for any request
    for seal in (lambda: kit.create_intent(document_type, {"n": 1}), lambda: kit.create_file_intent(document_type, b"%PDF-1.7")):
        with pytest.raises(ValidPayError) as exc:
            seal()
        assert exc.value.code == "invalid_argument"


def _open(bound: str, shown: dict, road: str):
    """Sealed over the text ``bound``; the API shows ``shown``."""
    key = generate_key()
    share_a, share_b = split_key(key)
    api = _Answer({"intent_id": "vp_1", "encryption_version": 2, "encrypted_payload": encrypt('{"n": 1}', key, bound), **shown})
    if road == "verify_intent":
        return ValidPayClient("k", session=_Session(api)).verify_intent("vp_1", key).payload  # type: ignore[arg-type]
    session = _Session(api, _Answer({"key_fragment_b": share_b, "fragment_b": share_b}))
    return ValidPayClient("k", session=session).verify_split_key_intent("vp_1", share_a).payload  # type: ignore[arg-type]


@pytest.mark.parametrize("road", ["verify_intent", "verify_split_key_intent"])
@pytest.mark.parametrize(
    "bound, shown",
    [
        ('{"document_type":"Façade permit","valid_from":null,"valid_until":null}', {"document_type": "Façade permit"}),
        # What this kit bound before 2.0.0:
        ('{"document_type":"Fa\\u00e7ade permit","valid_from":null,"valid_until":null}', {"document_type": "Façade permit"}),
        ('{"document_type":"invoice","valid_from":2152948880443,"valid_until":null}', {"document_type": "invoice", "valid_from": "2038-03-23T09:21:20.444Z"}),
    ],
)
def test_the_client_opens_it_and_not_as_another_type(bound, shown, road):
    assert _open(bound, shown, road) == {"n": 1}
    with pytest.raises(ValidPayError) as exc:
        _open(bound, {**shown, "document_type": "Façade licence"}, road)
    assert exc.value.code == "decryption_failed"
