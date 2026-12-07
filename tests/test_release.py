"""The 2.0.0 release (Command's approved versions, 2026-12-07): one version
everywhere, dated only on the day it is published, with what an upgrader must
change, and the licence in the form setuptools keeps building."""
import re
from pathlib import Path

import validpay

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def test_one_version_everywhere_undated_until_published():
    version = re.search(r'^version = "([^"]+)"', PYPROJECT, re.M).group(1)
    assert version == "2.0.0"
    assert validpay.__version__ == version
    top = re.search(r"^## \[([^\]]+)\] - (.+)$", CHANGELOG, re.M)
    assert top.group(1) == version
    assert top.group(2) == "unreleased"
    assert "**Upgrading from 1.6.0 (breaking): what to change.**" in CHANGELOG


def test_licence_is_an_spdx_expression():
    assert 'license = "MIT"' in PYPROJECT
    assert 'license-files = ["LICENSE"]' in PYPROJECT
    assert "License :: OSI Approved" not in PYPROJECT
    assert re.search(r'"setuptools>=(\d+)', PYPROJECT).group(1) == "77"
