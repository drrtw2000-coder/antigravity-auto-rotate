"""Classify Antigravity Stop hook payloads for safe quota-exhaustion rotation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .config import RotatorConfig

_SECRET_PATTERNS = [
    re.compile(r"ya29\.[A-Za-z0-9._\-]+"),
    re.compile(r"1//[A-Za-z0-9._\-]+"),
    re.compile(r"GOCSPX-[A-Za-z0-9._\-]+"),
    re.compile(r"AIza[A-Za-z0-9._\-]+"),
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]+", re.IGNORECASE),
    re.compile(r'("?(?:access_token|refresh_token|id_token|csrfToken|client_secret)"?\s*[:=]\s*"?)[^"\s,&}]+', re.IGNORECASE),
    re.compile(r"([?&](?:code|plt|token|refresh_token|access_token)=)[^&\s#]+", re.IGNORECASE),
]

_RESET_RE = re.compile(
    r"resets?\s+in\s+(?:(\d+)\s*d)?\s*(?:(\d+)\s*h)?\s*(?:(\d+)\s*m)?\s*(?:(\d+)\s*s)?",
    re.IGNORECASE,
)

_NON_ROTATABLE_REASONS = {
    "NO_TOOL_CALL",
    "USER_CANCELED",
    "MAX_INVOCATIONS",
    "MAX_FORCED_INVOCATIONS",
    "MAX_TOKEN_BUDGET_EXCEEDED",
    "TERMINAL_STEP_TYPE",
    "TERMINAL_CUSTOM_HOOK",
    "INJECTED_RESPONSE",
}

_THREE_P_HINTS = ("claude", "gpt", "opus", "sonnet", "haiku", "o1-", "o3-", "3p")


@dataclass(frozen=True)
class Classification:
    should_rotate: bool
    kind: str  # "none" | "quota_exhausted" | "ineligible_403" | "unauthorized_client" | "capacity_transient"
    pool: str  # "gemini" | "3p"
    reason: str
    reset_in_seconds: int | None = None
    error_summary: str = ""


def redact_secrets(text: str) -> str:
    if not text:
        return ""
    out = text
    for pat in _SECRET_PATTERNS:
        if pat.groups >= 1:
            out = pat.sub(r"\1[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED]", out)
    return out


def detect_pool(model_name: str | None) -> str:
    low = (model_name or "").lower()
    if any(hint in low for hint in _THREE_P_HINTS):
        return "3p"
    return "gemini"


def parse_reset_duration_seconds(text: str | None) -> int | None:
    if not text:
        return None
    m = _RESET_RE.search(text)
    if not m:
        return None
    days, hours, mins, secs = (int(g) if g else 0 for g in m.groups())
    total = days * 86400 + hours * 3600 + mins * 60 + secs
    return total if total > 0 else None


def classify_stop_event(payload: dict[str, Any], cfg: RotatorConfig | None = None) -> Classification:
    cfg = cfg or RotatorConfig()
    term_reason = str(payload.get("terminationReason") or "").strip().upper()
    raw_error = str(payload.get("error") or "").strip()
    model_name = str(payload.get("modelName") or "")
    pool = detect_pool(model_name)
    summary = redact_secrets(raw_error).replace("\n", " ").strip()[:240]

    if not raw_error:
        return Classification(
            should_rotate=False,
            kind="none",
            pool=pool,
            reason=f"no_error ({term_reason or 'empty'})",
            error_summary="",
        )

    low = raw_error.lower()

    # Explicitly ignore transient server-side capacity exhaustion (not individual account quota)
    if "model_capacity_exhausted" in low or '"error_number":"2010"' in low or "error_number: 2010" in low:
        return Classification(
            should_rotate=False,
            kind="capacity_transient",
            pool=pool,
            reason="transient MODEL_CAPACITY_EXHAUSTED (server capacity, not account quota)",
            error_summary=summary,
        )

    # Ignore explicit non-error stops even if a stale error field were somehow populated without ERROR
    if term_reason in _NON_ROTATABLE_REASONS and term_reason != "":
        return Classification(
            should_rotate=False,
            kind="none",
            pool=pool,
            reason=f"non_rotatable_termination_reason ({term_reason})",
            error_summary=summary,
        )

    # 1. Primary trigger: individual account quota exhausted (HTTP 429)
    # Note: intentionally ignores `fullyIdle` because real Antigravity quota stops
    # can emit fullyIdle=False when a background task or subagent was active.
    is_individual_quota = (
        "individual quota reached" in low
        or ("resourceexhausted" in low and "429" in low)
        or ("resource_exhausted" in low and "429" in low and "quota" in low)
    )
    if is_individual_quota:
        reset_s = parse_reset_duration_seconds(raw_error)
        if not cfg.rotate_on_quota_exhausted:
            return Classification(
                should_rotate=False,
                kind="quota_exhausted",
                pool=pool,
                reason="quota_exhausted disabled in config",
                reset_in_seconds=reset_s,
                error_summary=summary,
            )
        return Classification(
            should_rotate=True,
            kind="quota_exhausted",
            pool=pool,
            reason="individual account quota exhausted (HTTP 429)",
            reset_in_seconds=reset_s,
            error_summary=summary,
        )

    # 2. Secondary trigger: active account lost eligibility / valid license mid-session (HTTP 403)
    if "you do not have a valid license" in low or "validation_required" in low:
        return Classification(
            should_rotate=cfg.rotate_on_ineligible_403,
            kind="ineligible_403",
            pool=pool,
            reason="active account license/eligibility rejected (HTTP 403)",
            reset_in_seconds=None,
            error_summary=summary,
        )

    # 3. Tertiary trigger: legacy OAuth client refresh failure (1071 token in Unified slot)
    if "unauthorized_client" in low:
        return Classification(
            should_rotate=cfg.rotate_on_unauthorized_client,
            kind="unauthorized_client",
            pool=pool,
            reason="legacy OAuth client unauthorized_client failure",
            reset_in_seconds=None,
            error_summary=summary,
        )

    return Classification(
        should_rotate=False,
        kind="none",
        pool=pool,
        reason="error does not match account rotation rules",
        error_summary=summary,
    )
