"""What this public package and repository show (VP-053, VP-054, VP-127, VP-196).

The repository is public and its README and pyproject become the PyPI page,
so they follow ValidPay's claims rule: never "blind", "split key",
"zero-knowledge", "tamper-proof", "unfakeable", "works offline", patent
words or compliance badges; never a third company's name or internal
docket numbers.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

BANNED = [
    r"\bblind\b",
    r"blind-escrow",
    r"split[- ]key",
    r"zero[- ]knowledge",
    r"tamper[- ]proof",
    r"unfakeable",
    r"works offline",
    r"offline verification",
    r"\bpatent",
    r"bank[- ]grade",
    r"military",
    r"never (sees|read)",
    r"can ?not read",
    r"SOC ?2",
    r"Check 21",
]
NEVER_ANYWHERE = [r"MiLu", r"MILU-PAT", r"MiLu Technologies"]


def _package_sources():
    return sorted((ROOT / "validpay").glob("*.py"))


def test_no_third_company_or_docket_numbers_in_the_package_or_its_pages():
    files = _package_sources() + [ROOT / "README.md", ROOT / "pyproject.toml"]
    for f in files:
        text = f.read_text(encoding="utf-8")
        for pat in NEVER_ANYWHERE:
            assert not re.search(pat, text), f"{f.name}: {pat}"


def test_the_check21_report_is_not_in_the_repository():
    assert not (ROOT / "check21").exists()


def test_the_offline_cache_is_gone():
    # It kept the key beside the lock and could not check current documents
    # (VP-127); offline verification is a feature ValidPay refused.
    assert importlib.util.find_spec("validpay.offline") is None
    import validpay

    assert not hasattr(validpay, "OfflineCache")


def test_the_pypi_page_texts_use_approved_words():
    for f in [ROOT / "README.md", ROOT / "pyproject.toml"]:
        text = f.read_text(encoding="utf-8")
        for pat in BANNED:
            assert not re.search(pat, text, re.I), f"{f.name}: {pat}"


def test_the_reported_version_is_the_package_version():
    import validpay

    toml = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"', toml, re.M).group(1)
    assert validpay.__version__ == version


def test_the_shipped_sources_use_approved_words():
    # The wheel ships validpay/*.py; their docstrings and comments are public too.
    for f in _package_sources():
        text = f.read_text(encoding="utf-8")
        for pat in BANNED:
            assert not re.search(pat, text, re.I), f"{f.name}: {pat}"


def test_the_python_floor_is_the_same_everywhere():
    toml = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert 'requires-python = ">=3.10"' in toml
    assert "Python :: 3.9" not in toml
    assert "Requires Python 3.10+." in readme


def test_the_readme_says_a_revoked_document_raises_intent_revoked():
    """verify_intent raises intent_revoked for a revoked document
    (test_client.py::test_verify_intent_revoked_raises_intent_revoked); the
    README must not say the answer comes back with status "revoked"."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "intent_revoked" in readme
    assert not re.search(r"answer\s+says\s+`revoked`", readme)
    assert '"active" or "revoked"' not in readme


def test_the_changelog_uses_approved_words_and_no_internal_notes():
    """Second reader on the kits (item 2): CHANGELOG.md ships in the sdist
    (MANIFEST.in), so it follows the same rule, history included, and says
    nothing internal about who decides publishing."""
    assert "include CHANGELOG.md" in (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    flat = re.sub(r"\s+", " ", text)
    for pat in BANNED + [r"only ever sees", r"\bMike\b", r"publishing is on"]:
        assert not re.search(pat, flat, re.I), f"CHANGELOG.md: {pat}"
