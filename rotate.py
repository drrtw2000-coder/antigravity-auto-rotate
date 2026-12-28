"""Entrypoint launcher: python rotate.py <command>."""

from __future__ import annotations

import sys

from antigravity_rotator.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
