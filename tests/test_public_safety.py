from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

_FORBIDDEN_STRINGS = (
    "dasuni3124",
    "dimensional.alienhuman",
    "sunilwijesuriya2",
    "ramilaridma",
    "grandenancy73",
    "sahanwijesundara",
    "iglivez3151",
    "chatgptq82",
    "drrtw2001",
    "drrtw2002",
    "drrtw2003",
    "emilygraceq99",
    "ljackson3146",
    "ljackson3176",
    "C:\\Users\\Admin",
    "D:/repos",
    "D:\\repos",
    "agent-config-research",
    "agy-manager-src",
)

_SECRET_PATTERNS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bya29\.[0-9A-Za-z_\-]{16,}\b"),
    re.compile(r"\bGOCSPX-[A-Za-z0-9._\-]{12,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),
)


def test_no_personal_data_or_secrets_in_repo() -> None:
    skip_dirs = {".git", "__pycache__", ".pytest_cache"}
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file() or any(part in skip_dirs for part in path.parts):
            continue
        if path.name == "test_public_safety.py" or path.suffix == ".pyc":
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for needle in _FORBIDDEN_STRINGS:
            assert needle not in text, f"Found forbidden string {needle!r} in {path}"
        for rx in _SECRET_PATTERNS:
            assert rx.search(text) is None, f"Found potential secret {rx.pattern} in {path}"
