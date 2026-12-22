"""W8 (Dec 22): the API builds a verify link as
<verify>/<id>?t=validpay&m=<code>#key=... (ValidPay-API src/services/endCell.ts);
this kit writes ``?m=`` only when it is given no tenant. So a public text that
speaks of THE verify URL's anti-fake code calls it ``m=``. ``?m=`` stays only
where it is true: the rail's piece request, the builder's own no-tenant note,
and the README example that prints the default link.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

ALLOWED = {
    "README.md": [
        "print(result.verify_url())  # https://verify.keyhalve.com/verify/vp_...?m=...#key=...",
        # His approved words (W-88: a, Dec 22): the no-tenant link, as it is written.
        'Pass `tenant="validpay"` to get the API\'s own form, `…/verify/<id>?t=validpay&m=<code>#key=…`; without it the link is `…/verify/<id>?m=<code>#key=…`. Both open.',
    ],
    "validpay/pdf.py": ["(with no tenant the code comes first, as ?m=)"],
    "validpay/types.py": ["(with no tenant the code comes first, as ?m=)."],
    "validpay/rail.py": ["mac_query = f\"?m={quote(qr_mac, safe='')}\" if qr_mac is not None else \"\""],
}


def _files():
    return ["README.md", "CLAUDE.md"] + sorted(f"validpay/{p.name}" for p in (ROOT / "validpay").glob("*.py"))


def _changelog_current_release() -> str:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    start = text.index("## [2.0.0]")
    return text[start:text.index("\n## [", start + 1)]


def test_every_remaining_question_mark_m_is_true():
    stray = []
    for f in _files():
        for i, line in enumerate((ROOT / f).read_text(encoding="utf-8").splitlines(), start=1):
            if "?m=" in line and not any(a in line for a in ALLOWED.get(f, [])):
                stray.append(f"{f}:{i}: {line.strip()}")
    for line in _changelog_current_release().splitlines():
        # His approved change-list line (W-88: a, Dec 22) names the old text.
        if "?m=" in line and line != "- Texts that named the verify URL's code `?m=` now say `m=`.":
            stray.append(f"CHANGELOG.md [2.0.0]: {line.strip()}")
    assert stray == []


def test_each_allowed_line_is_still_there():
    for f, lines in ALLOWED.items():
        text = (ROOT / f).read_text(encoding="utf-8")
        for line in lines:
            assert line in text, (f, line)


def test_the_two_error_messages_name_the_code_m():
    assert "qr_mac must be the verify URL's `m=` value" in (ROOT / "validpay/client.py").read_text(encoding="utf-8")
    assert "pass the verify URL's `m=` value as " in (ROOT / "validpay/rail.py").read_text(encoding="utf-8")
