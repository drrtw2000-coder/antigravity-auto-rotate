"""Pool diff, read-only verify recheck, and isolated assisted OAuth onboarding.

Zero secrets are stored in this repository. Client credentials are read at runtime
from environment variables (AGY_OAUTH_CLIENT_ID / AGY_OAUTH_CLIENT_SECRET) or from
the local Antigravity Manager source file configured in `am_auth_source`.
OAuth URLs, auth codes, tokens, passwords, and full validation URLs are never printed.
"""

from __future__ import annotations

import csv
import hmac
import html
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from .classifier import redact_secrets
from .config import RotatorConfig
from .eligibility import (
    AccountCandidate,
    HttpPostFn,
    LOAD_CODE_ASSIST_URL,
    QUOTA_SUMMARY_URL,
    REQUIRED_PROJECT,
    PoolCheckResult,
    RefreshFn,
    check_account_live,
    default_http_post,
    default_refresh_account,
    load_account_records,
    parse_load_code_assist,
    parse_quota_summary,
)
from .state import atomic_write_json

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v2/userinfo"
GOOGLE_TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"

UNIFIED_CLIENT_KEY = "antigravity_unified"
# Exact scope set verified on working `ready` Desktop accounts (884 client).
UNIFIED_FULL_SCOPES: tuple[str, ...] = (
    "openid",
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/cclog",
    "https://www.googleapis.com/auth/experimentsandconfigs",
    "https://www.googleapis.com/auth/aicode",
)

_CHALLENGE_MARKERS = (
    "recaptcha",
    "captcha",
    "g.co/sc",
    "verify your info",
    "verify it's you",
    "verify it’s you",
    "security code",
    "take a selfie",
    "scan the qr",
    "qr code",
    "2-step verification",
)

_GCP_ID_RE = re.compile(r'pub\s+const\s+GCP_CLIENT_ID\s*:\s*&str\s*=\s*"([^"]+)"\s*;', re.DOTALL)
_GCP_SECRET_RE = re.compile(r'pub\s+const\s+GCP_CLIENT_SECRET\s*:\s*&str\s*=\s*"([^"]+)"\s*;', re.DOTALL)


@dataclass
class PoolDiff:
    csv_total: int
    store_total: int
    ready: list[str] = field(default_factory=list)
    eligible: list[str] = field(default_factory=list)
    verify: list[str] = field(default_factory=list)
    reauth: list[str] = field(default_factory=list)
    other: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    extra_in_store: list[str] = field(default_factory=list)
    forgotten_present: list[str] = field(default_factory=list)


@dataclass
class OnboardResult:
    email: str
    status: str  # "imported" | "skipped_by_user" | "timeout" | "mismatch" | "oauth_error" | "import_failed"
    tag: str = ""
    reason: str = ""
    account_id: str = ""
    gemini_pct: float | None = None
    scopes_count: int = 0
    project_id: str | None = None
    current_tier: str | None = None


@dataclass
class VerifyAssistedResult:
    email: str
    status: str  # "cleared" | "still_verify" | "skipped_restricted_age" | "no_url" | "error" | "dry_run"
    tag: str = ""
    reason: str = ""
    account_id: str = ""
    gemini_pct: float | None = None


def load_unified_oauth_credentials(cfg: RotatorConfig) -> tuple[str, str]:
    """Load 884 Unified OAuth client credentials at runtime (never stored in repo)."""
    env_id = (os.environ.get("AGY_OAUTH_CLIENT_ID") or "").strip()
    env_secret = (os.environ.get("AGY_OAUTH_CLIENT_SECRET") or "").strip()
    if env_id and env_secret:
        return env_id, env_secret

    if not cfg.am_auth_source:
        raise RuntimeError(
            "Unified OAuth credentials unavailable: set AGY_OAUTH_CLIENT_ID and "
            "AGY_OAUTH_CLIENT_SECRET (or configure am_auth_source in config.json)."
        )
    src = Path(cfg.am_auth_source)
    if not src.is_file():
        raise RuntimeError(
            "Unified OAuth credentials unavailable: set AGY_OAUTH_CLIENT_ID/AGY_OAUTH_CLIENT_SECRET "
            f"or ensure Manager source exists at {src}"
        )
    text = src.read_text(encoding="utf-8")
    m_id = _GCP_ID_RE.search(text)
    m_sec = _GCP_SECRET_RE.search(text)
    if not m_id or not m_sec:
        raise RuntimeError("Could not parse GCP_CLIENT_ID / GCP_CLIENT_SECRET from Manager auth source.")
    return m_id.group(1).strip(), m_sec.group(1).strip()


def load_csv_emails(csv_path: Path) -> list[str]:
    if not csv_path.is_file():
        return []
    seen: set[str] = set()
    out: list[str] = []
    with open(csv_path, encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            em = str(row.get("email") or "").strip().lower()
            if em and em not in seen:
                seen.add(em)
                out.append(em)
    return out


def compute_pool_diff(cfg: RotatorConfig) -> PoolDiff:
    csv_emails = load_csv_emails(Path(cfg.old_accounts_csv))
    csv_set = set(csv_emails)
    records = load_account_records(cfg)
    forgotten_set = {e.strip().lower() for e in cfg.forgotten_emails}

    diff = PoolDiff(csv_total=len(csv_emails), store_total=len(records))
    store_emails: set[str] = set()
    for rec in records:
        em = str(rec.get("email") or "").strip().lower()
        if not em:
            continue
        store_emails.add(em)
        tags_low = {str(t).lower() for t in (rec.get("tags") or [])}
        if "ready" in tags_low:
            diff.ready.append(em)
        elif "eligible" in tags_low:
            diff.eligible.append(em)
        elif "verify" in tags_low:
            diff.verify.append(em)
        elif "reauth" in tags_low:
            diff.reauth.append(em)
        else:
            diff.other.append(em)

    diff.ready.sort()
    diff.eligible.sort()
    diff.verify.sort()
    diff.reauth.sort()
    diff.other.sort()
    diff.missing = sorted(csv_set - store_emails)
    diff.extra_in_store = sorted(store_emails - csv_set)
    diff.forgotten_present = sorted(e for e in (csv_set | store_emails) if e in forgotten_set)
    return diff


def select_onboard_candidates(
    diff: PoolDiff,
    group: str,
    *,
    skip_forgotten: bool = True,
    forgotten_emails: list[str] | None = None,
    only_emails: list[str] | None = None,
    limit: int | None = None,
) -> list[str]:
    if only_emails:
        selected = [e.strip().lower() for e in only_emails if e.strip()]
    elif group == "missing":
        selected = list(diff.missing)
    elif group == "reauth":
        selected = list(diff.reauth)
    elif group == "verify":
        selected = list(diff.verify)
    elif group == "all":
        seen: set[str] = set()
        selected = []
        for bucket in (diff.missing, diff.reauth, diff.verify):
            for em in bucket:
                if em not in seen:
                    seen.add(em)
                    selected.append(em)
    else:
        raise ValueError(f"Unknown onboard group: {group!r}")

    if skip_forgotten:
        skip = {e.strip().lower() for e in (forgotten_emails or [])}
        selected = [e for e in selected if e not in skip]
    if limit is not None and limit >= 0:
        selected = selected[:limit]
    return selected


def recheck_verify_accounts(
    cfg: RotatorConfig,
    *,
    allow_refresh: bool = True,
    promote: bool = False,
    http_post: HttpPostFn = default_http_post,
    refresh_fn: RefreshFn = default_refresh_account,
    now: float | None = None,
) -> list[PoolCheckResult]:
    """Live-check `verify`-tagged accounts; promotes cleared ones only when `promote=True`."""
    records = load_account_records(cfg)
    results: list[PoolCheckResult] = []
    effective_refresh: RefreshFn = refresh_fn if allow_refresh else (lambda _c, _i: False)
    for rec in records:
        tags = [str(t) for t in (rec.get("tags") or [])]
        if "verify" not in {t.lower() for t in tags}:
            continue
        tok = rec.get("token") or {}
        try:
            exp = float(tok.get("expiry_timestamp") or 0.0)
            if exp > 1e12:
                exp /= 1000.0
        except (TypeError, ValueError):
            exp = 0.0
        cand = AccountCandidate(
            id=str(rec.get("id") or ""),
            email=str(rec.get("email") or ""),
            tags=tags,
            project_id=tok.get("project_id"),
            oauth_client_key=tok.get("oauth_client_key"),
            disabled=bool(rec.get("disabled")),
            banned=bool(rec.get("banned")),
            validation_blocked=bool(rec.get("validation_blocked")),
            expiry_timestamp=exp,
            has_access_token=bool(tok.get("access_token")),
            tag_rank=3,
        )
        res = check_account_live(cand, cfg, http_post=http_post, refresh_fn=effective_refresh, now=now)
        if promote and res.eligible and cand.id:
            new_tag = (
                "ready"
                if (res.gemini_fraction is not None and res.gemini_fraction >= cfg.ready_min_quota_fraction)
                else "eligible"
            )
            ok, msg = promote_cleared_account(cfg, cand.id, new_tag)
            if ok:
                res.tags = [new_tag]
                res.reason = f"promoted->{new_tag}"
            else:
                res.reason = f"cleared but promote failed: {msg}"
        results.append(res)
    results.sort(key=lambda r: (not r.eligible, -(r.gemini_fraction or -1.0), r.email.lower()))
    return results


def extract_validation_url(lca_body: dict[str, Any]) -> tuple[str | None, list[str]]:
    """Extract a validated HTTPS Google validationUrl and all ineligible reason codes."""
    ineligible = lca_body.get("ineligibleTiers") or []
    reasons: list[str] = []
    chosen: str | None = None
    for tier in ineligible:
        if not isinstance(tier, dict):
            continue
        code = str(tier.get("reasonCode") or "").strip()
        if code:
            reasons.append(code)
        vu = str(tier.get("validationUrl") or "").strip()
        if not chosen and code == "VALIDATION_REQUIRED" and vu:
            parsed = urllib.parse.urlparse(vu)
            host = (parsed.hostname or "").lower()
            if parsed.scheme == "https" and (host == "google.com" or host.endswith(".google.com")):
                chosen = vu
    return chosen, reasons


def promote_cleared_account(cfg: RotatorConfig, account_id: str, tag: str) -> tuple[bool, str]:
    """Clear local validation lock and promote tag via Manager CLI (single writer)."""
    am_path = Path(cfg.am_exe)
    if not am_path.is_file():
        return False, f"am.exe not found at {am_path}"
    creationflags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    subprocess.run(
        [str(am_path), "unblock", account_id],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=15,
        creationflags=creationflags,
        check=False,
    )
    subprocess.run(
        [str(am_path), "refresh", account_id],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=cfg.refresh_timeout_seconds,
        creationflags=creationflags,
        check=False,
    )
    tag_res = subprocess.run(
        [str(am_path), "tag", account_id, "set", tag],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        creationflags=creationflags,
        check=False,
    )
    if tag_res.returncode != 0:
        return False, f"am tag set exit={tag_res.returncode}: {redact_secrets(tag_res.stderr or tag_res.stdout)[:120]}"
    return True, "ok"


def copy_text_to_clipboard(text: str) -> bool:
    """Best-effort clipboard copy (Windows clip.exe) so the user can just Ctrl+V the email."""
    if os.name == "nt":
        creationflags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
        try:
            res = subprocess.run(
                ["clip.exe"],
                input=text.encode("utf-16-le"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                creationflags=creationflags,
                check=False,
            )
            return res.returncode == 0
        except Exception:
            return False
    return False


def _write_verify_helper_pages(
    tmp_profile: str,
    email: str,
    validation_url: str,
    index: int,
    total: int,
) -> tuple[str, str]:
    em = html.escape(email)
    em_js = json.dumps(email)
    info_html = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>[{index}/{total}] Antigravity Account Verification</title></head>"
        "<body style='font-family:Segoe UI,sans-serif;max-width:560px;margin:2rem auto;line-height:1.5;color:#111'>"
        f"<h2>[{index}/{total}] Verify:</h2>"
        f"<div style='display:flex;gap:0.5rem;align-items:center;margin:0.75rem 0'>"
        f"<code style='font-size:1.15rem;padding:0.4rem 0.7rem;background:#f3f4f6;border-radius:6px'>{em}</code>"
        f"<button onclick=\"navigator.clipboard.writeText({em_js})\" style='padding:0.4rem 0.8rem;cursor:pointer'>Copy</button>"
        "</div>"
        "<p><strong>The email is already copied to your clipboard</strong> — press <code>Ctrl+V</code> in the Google tab.</p>"
        "<p><strong>Normal unmodified Microsoft Edge</strong> with an isolated temporary profile (signed <code>validationUrl</code> cannot prefill email).</p>"
        "<ul>"
        "<li>Complete Google's verification prompt manually in the Google tab (zero automation/clicks).</li>"
        "<li>We re-check live <code>loadCodeAssist</code> every ~8 seconds and close automatically once cleared.</li>"
        "<li>If Google shows <em>Authentication successful</em> or you want to skip, just <strong>close this isolated Edge window</strong> — we'll do one final check and move straight to the next account.</li>"
        "</ul></body></html>"
    )
    info_path = Path(tmp_profile) / "info.html"
    info_path.write_text(info_html, encoding="utf-8")

    safe_url = html.escape(validation_url, quote=True)
    open_html = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<meta http-equiv='refresh' content='0;url={safe_url}'>"
        "<title>Opening Google Verification...</title></head>"
        "<body style='font-family:Segoe UI,sans-serif;padding:2rem'>"
        "<p>Opening Google Verification...</p>"
        "</body></html>"
    )
    open_path = Path(tmp_profile) / "open.html"
    open_path.write_text(open_html, encoding="utf-8")
    return info_path.as_uri(), open_path.as_uri()


def _read_fresh_access_token(
    cfg: RotatorConfig,
    rec: dict[str, Any],
    *,
    refresh_fn: RefreshFn,
) -> str | None:
    acc_id = str(rec.get("id") or "")
    tok = rec.get("token") or {}
    at = str(tok.get("access_token") or "")
    try:
        exp = float(tok.get("expiry_timestamp") or 0.0)
        if exp > 1e12:
            exp /= 1000.0
    except (TypeError, ValueError):
        exp = 0.0
    if not at or (exp - time.time()) < cfg.token_min_ttl_seconds:
        if acc_id and refresh_fn(cfg, acc_id):
            p = Path(cfg.accounts_dir) / f"{acc_id}.json"
            if p.is_file():
                try:
                    fresh = json.loads(p.read_text(encoding="utf-8"))
                    at = str((fresh.get("token") or {}).get("access_token") or "")
                except (OSError, json.JSONDecodeError):
                    pass
    return at or None


def run_verify_assisted_batch(
    cfg: RotatorConfig,
    *,
    only_emails: list[str] | None = None,
    start_from: str | None = None,
    limit: int | None = None,
    timeout_seconds: int = 300,
    poll_seconds: float = 8.0,
    copy_email: bool = True,
    dry_run: bool = False,
    http_post: HttpPostFn = default_http_post,
    refresh_fn: RefreshFn = default_refresh_account,
) -> list[VerifyAssistedResult]:
    """Open each verify account's Google validationUrl in normal isolated Edge."""
    records = load_account_records(cfg)
    explicit = {e.strip().lower() for e in (only_emails or []) if e.strip()}
    targets: list[dict[str, Any]] = []
    for rec in records:
        em = str(rec.get("email") or "").strip().lower()
        tags_low = {str(t).lower() for t in (rec.get("tags") or [])}
        if explicit:
            if em in explicit:
                targets.append(rec)
        elif "verify" in tags_low:
            targets.append(rec)
    targets.sort(key=lambda r: str(r.get("email") or "").lower())
    if start_from:
        sf = start_from.strip().lower()
        targets = [r for r in targets if str(r.get("email") or "").strip().lower() >= sf]
    if limit is not None and limit >= 0:
        targets = targets[:limit]

    if not targets:
        print("No verify accounts matched.", flush=True)
        return []

    edge_exe = None if dry_run else find_edge_executable()
    results: list[VerifyAssistedResult] = []
    total = len(targets)

    for idx, rec in enumerate(targets, 1):
        email = str(rec.get("email") or "").strip().lower()
        acc_id = str(rec.get("id") or "")
        if dry_run:
            results.append(VerifyAssistedResult(email=email, status="dry_run", account_id=acc_id))
            print(f"[{idx}/{total}] {email} (would verify)", flush=True)
            continue

        at = _read_fresh_access_token(cfg, rec, refresh_fn=refresh_fn)
        if not at:
            res = VerifyAssistedResult(email=email, status="error", account_id=acc_id, reason="missing/unrefreshable token")
            results.append(res)
            print(f"[{idx}/{total}] {email} -> error ({res.reason})", flush=True)
            continue

        headers = {
            "Authorization": f"Bearer {at}",
            "Content-Type": "application/json",
            "User-Agent": "antigravity",
            "X-Aicode-Account-Track": "consumer",
        }
        lca_st, lca_body = http_post(LOAD_CODE_ASSIST_URL, headers, {"metadata": {"ideType": "ANTIGRAVITY"}})
        ok, reason, _ct, _proj = parse_load_code_assist(lca_st, lca_body)
        if ok:
            q_st, q_body = http_post(QUOTA_SUMMARY_URL, headers, {"project": REQUIRED_PROJECT})
            gf, _gr, _tf, _tr = parse_quota_summary(q_body) if q_st == 200 else (None, None, None, None)
            tag = "ready" if (gf is not None and gf >= cfg.ready_min_quota_fraction) else "eligible"
            p_ok, p_msg = promote_cleared_account(cfg, acc_id, tag)
            res = VerifyAssistedResult(
                email=email,
                status="cleared" if p_ok else "error",
                tag=tag if p_ok else "",
                reason="already cleared" if p_ok else p_msg,
                account_id=acc_id,
                gemini_pct=gf,
            )
            results.append(res)
            pct = f"{gf*100:.1f}%" if gf is not None else "-"
            print(f"[{idx}/{total}] {email} -> {res.status} tag={res.tag} gemini={pct} ({res.reason})", flush=True)
        else:
            val_url, reasons = extract_validation_url(lca_body)
            if not explicit and "RESTRICTED_AGE" in reasons:
                res = VerifyAssistedResult(email=email, status="skipped_restricted_age", account_id=acc_id, reason="RESTRICTED_AGE")
                results.append(res)
                print(f"[{idx}/{total}] {email} -> skipped_restricted_age", flush=True)
            elif not val_url:
                res = VerifyAssistedResult(email=email, status="no_url", account_id=acc_id, reason=reason)
                results.append(res)
                print(f"[{idx}/{total}] {email} -> no_url ({reason})", flush=True)
            else:
                copied = copy_text_to_clipboard(email) if copy_email else False
                clip_note = " — email copied to clipboard (Ctrl+V)" if copied else ""
                print(
                    f"\n[{idx}/{total}] {email}: opening Google verification in normal isolated Edge{clip_note} (auto-checks every {int(poll_seconds)}s; close window when done or to skip).",
                    flush=True,
                )
                tmp_profile = tempfile.mkdtemp(prefix="agy-verify-")
                proc: subprocess.Popen[Any] | None = None
                cleared = False
                gf: float | None = None
                try:
                    info_uri, open_uri = _write_verify_helper_pages(tmp_profile, email, val_url, idx, total)
                    proc = subprocess.Popen(
                        [
                            edge_exe or "msedge.exe",
                            f"--user-data-dir={tmp_profile}",
                            "--no-first-run",
                            "--no-default-browser-check",
                            "--disable-sync",
                            "--new-window",
                            info_uri,
                            open_uri,
                        ],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        close_fds=True,
                    )
                    deadline = time.time() + timeout_seconds
                    next_poll = time.time() + poll_seconds
                    seen_alive = False
                    exited_at: float | None = None
                    while time.time() < deadline:
                        if proc.poll() is None:
                            seen_alive = True
                            exited_at = None
                        else:
                            if exited_at is None:
                                exited_at = time.time()
                            if (time.time() - exited_at) >= 3.0 and (seen_alive or not _isolated_edge_running(tmp_profile)):
                                if not _isolated_edge_running(tmp_profile):
                                    break
                                exited_at = time.time()
                        if time.time() >= next_poll:
                            c_st, c_body = http_post(LOAD_CODE_ASSIST_URL, headers, {"metadata": {"ideType": "ANTIGRAVITY"}})
                            c_ok, _, _, _ = parse_load_code_assist(c_st, c_body)
                            if c_ok:
                                cleared = True
                                break
                            next_poll = time.time() + poll_seconds
                        time.sleep(0.5)
                finally:
                    if proc is not None:
                        _terminate_isolated_edge(proc, tmp_profile)
                    time.sleep(0.3)
                    shutil.rmtree(tmp_profile, ignore_errors=True)

                # One final live check in case verification cleared right as the window closed
                if not cleared:
                    c_st, c_body = http_post(LOAD_CODE_ASSIST_URL, headers, {"metadata": {"ideType": "ANTIGRAVITY"}})
                    c_ok, last_reason, _, _ = parse_load_code_assist(c_st, c_body)
                    cleared = c_ok
                else:
                    last_reason = "eligible"

                if cleared:
                    q_st, q_body = http_post(QUOTA_SUMMARY_URL, headers, {"project": REQUIRED_PROJECT})
                    gf, _gr, _tf, _tr = parse_quota_summary(q_body) if q_st == 200 else (None, None, None, None)
                    tag = "ready" if (gf is not None and gf >= cfg.ready_min_quota_fraction) else "eligible"
                    p_ok, p_msg = promote_cleared_account(cfg, acc_id, tag)
                    res = VerifyAssistedResult(
                        email=email,
                        status="cleared" if p_ok else "error",
                        tag=tag if p_ok else "",
                        reason="promoted" if p_ok else p_msg,
                        account_id=acc_id,
                        gemini_pct=gf,
                    )
                    pct = f"{gf*100:.1f}%" if gf is not None else "-"
                    print(f"[{idx}/{total}] {email} -> {res.status} tag={res.tag} gemini={pct}", flush=True)
                else:
                    res = VerifyAssistedResult(
                        email=email,
                        status="still_verify",
                        tag="verify",
                        reason=last_reason,
                        account_id=acc_id,
                    )
                    print(f"[{idx}/{total}] {email} -> still_verify ({last_reason})", flush=True)
                results.append(res)

        atomic_write_json(
            cfg.last_verify_report_path,
            {
                "updated_at": time.time(),
                "total": total,
                "completed": idx,
                "results": [asdict(r) for r in results],
            },
        )
    return results


def build_unified_auth_url(client_id: str, redirect_uri: str, state: str, login_hint: str) -> str:
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(UNIFIED_FULL_SCOPES),
        "state": state,
        "access_type": "offline",
        "prompt": "consent",
        "login_hint": login_hint,
    }
    return f"{GOOGLE_AUTH_URL}?{urllib.parse.urlencode(params)}"


def is_safe_identifier_page(
    url: str,
    *,
    has_email_input: bool,
    has_password_input: bool,
    page_text_lower: str = "",
    has_recaptcha_iframe: bool = False,
) -> bool:
    """Return True ONLY on Google's email identifier page with no challenge present."""
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    if host != "accounts.google.com":
        return False
    if "challenge/" in path or "/consent" in path or "/speedbump" in path:
        return False
    if not (
        path.startswith("/v3/signin/identifier")
        or path.startswith("/signin/v2/identifier")
        or path.startswith("/o/oauth2/")
        or path == "/accountchooser"
    ):
        return False
    if not has_email_input or has_password_input or has_recaptcha_iframe:
        return False
    if any(marker in page_text_lower for marker in _CHALLENGE_MARKERS):
        return False
    return True


def classify_account_from_live_check(
    cfg: RotatorConfig,
    *,
    lca_status: int,
    lca_body: dict[str, Any],
    quota_status: int,
    quota_body: dict[str, Any],
) -> tuple[str, bool, str, str | None, str | None, float | None]:
    """Return (tag, validation_blocked, reason, current_tier, project_id, gemini_fraction)."""
    ok, reason, current_tier, project_id = parse_load_code_assist(lca_status, lca_body)
    if not ok:
        is_validation = reason == "VALIDATION_REQUIRED"
        return "verify", is_validation, reason, current_tier, project_id, None
    if quota_status != 200:
        return "eligible", False, f"retrieveUserQuotaSummary HTTP {quota_status}", current_tier, project_id, None
    gf, _gr, _tf, _tr = parse_quota_summary(quota_body)
    if gf is not None and gf >= cfg.ready_min_quota_fraction:
        return "ready", False, "eligible", current_tier, project_id, gf
    return "eligible", False, "eligible (low quota)", current_tier, project_id, gf


def build_manager_account_payload(
    *,
    email: str,
    name: str | None,
    token_resp: dict[str, Any],
    tag: str,
    validation_blocked: bool,
    project_id: str | None,
    existing_record: dict[str, Any] | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    ts = int(time.time() if now is None else now)
    expires_in = int(token_resp.get("expires_in") or 3600)
    existing = existing_record or {}
    account_id = str(existing.get("id") or uuid.uuid4())
    acc: dict[str, Any] = {
        "id": account_id,
        "email": email.strip().lower(),
        "name": name or existing.get("name"),
        "priority": existing.get("priority") if existing.get("priority") is not None else 50,
        "token": {
            "access_token": str(token_resp.get("access_token") or ""),
            "refresh_token": str(token_resp.get("refresh_token") or ""),
            "expires_in": expires_in,
            "token_type": str(token_resp.get("token_type") or "Bearer"),
            "expiry_timestamp": ts + expires_in,
            "project_id": project_id or (None if tag == "verify" else REQUIRED_PROJECT),
            "id_token": token_resp.get("id_token"),
            "oauth_client_key": UNIFIED_CLIENT_KEY,
            "is_gcp_tos": False,
        },
        "quota": None,
        "tags": [tag],
        "disabled": False,
        "banned": False,
        "proxy_disabled": False,
        "manual_proxy_disabled": False,
        "validation_blocked": bool(validation_blocked),
        "created_at": existing.get("created_at") or ts,
        "last_used": existing.get("last_used") or 0,
    }
    if existing.get("device_profile"):
        acc["device_profile"] = existing["device_profile"]
    return acc


class _OAuthCallbackState:
    def __init__(self, expected_state: str) -> None:
        self.expected_state = expected_state
        self.event = threading.Event()
        self.code: str | None = None
        self.error: str | None = None


def _start_callback_server(expected_state: str) -> tuple[ThreadingHTTPServer, _OAuthCallbackState, str]:
    cb = _OAuthCallbackState(expected_state)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/oauth-callback":
                self.send_response(404)
                self.end_headers()
                return
            qs = urllib.parse.parse_qs(parsed.query)
            state = (qs.get("state") or [""])[0]
            if not hmac.compare_digest(state, cb.expected_state):
                self.send_response(400)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"<html><body><h3>State mismatch. Please retry.</h3></body></html>")
                return
            err = (qs.get("error") or [""])[0]
            code = (qs.get("code") or [""])[0]
            if err:
                cb.error = err[:120]
            elif code:
                cb.code = code
            else:
                cb.error = "missing_code"
            cb.event.set()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            body = (
                "<html><body style='font-family:sans-serif;padding:2rem'>"
                "<h2>OAuth callback received</h2>"
                "<p>Returning to Antigravity Auto-Rotator. This isolated window will close automatically.</p>"
                "</body></html>"
            ).encode("utf-8")
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Never log request lines (they contain OAuth codes & state).
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, cb, f"http://127.0.0.1:{port}/oauth-callback"


def _exchange_auth_code(client_id: str, client_secret: str, code: str, redirect_uri: str) -> dict[str, Any]:
    data = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
            "grant_type": "authorization_code",
            "redirect_uri": redirect_uri,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        GOOGLE_TOKEN_URL,
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"token exchange HTTP {err.code}: {redact_secrets(raw)[:120]}") from None


def _http_get_json(url: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _import_and_tag_account(
    cfg: RotatorConfig,
    account_payload: dict[str, Any],
    *,
    tag: str,
) -> tuple[bool, str]:
    am_path = Path(cfg.am_exe)
    if not am_path.is_file():
        return False, f"am.exe not found at {am_path}"
    creationflags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    account_id = str(account_payload["id"])

    with tempfile.TemporaryDirectory(prefix="agy-import-") as tmp_dir:
        backup_path = Path(tmp_dir) / "account.json"
        atomic_write_json(backup_path, [account_payload])
        imp = subprocess.run(
            [str(am_path), "import", "--overwrite", str(backup_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            creationflags=creationflags,
            check=False,
        )
        if imp.returncode != 0:
            return False, f"am import exit={imp.returncode}: {redact_secrets(imp.stderr or imp.stdout)[:160]}"

    # Refresh quota/token state via Manager (single writer; never edits keyring).
    subprocess.run(
        [str(am_path), "refresh", account_id],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=cfg.refresh_timeout_seconds,
        creationflags=creationflags,
        check=False,
    )
    # Enforce tag derived from live loadCodeAssist gate (never trust cached 100%).
    tag_res = subprocess.run(
        [str(am_path), "tag", account_id, "set", tag],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        creationflags=creationflags,
        check=False,
    )
    if tag_res.returncode != 0:
        return False, f"am tag set exit={tag_res.returncode}: {redact_secrets(tag_res.stderr or tag_res.stdout)[:120]}"
    return True, "ok"


def find_edge_executable() -> str:
    """Locate standard Microsoft Edge binary (never uses Playwright/WebDriver)."""
    candidates = [
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
    ]
    for p in candidates:
        if p.is_file():
            return str(p)
    found = shutil.which("msedge") or shutil.which("msedge.exe")
    if found:
        return found
    raise RuntimeError("Microsoft Edge (msedge.exe) not found in standard install paths.")


def _terminate_isolated_edge(proc: subprocess.Popen[Any], tmp_profile: str) -> None:
    """Close ONLY the Edge instance tied to this unique temporary profile directory."""
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
    except Exception:
        pass
    if os.name == "nt":
        escaped = tmp_profile.replace("'", "''")
        ps = (
            "Get-CimInstance Win32_Process -Filter \"Name='msedge.exe'\" | "
            f"Where-Object {{ $_.CommandLine -and $_.CommandLine.Contains('{escaped}') }} | "
            "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
        )
        creationflags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
        try:
            subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                creationflags=creationflags,
                check=False,
            )
        except Exception:
            pass


def _isolated_edge_running(tmp_profile: str) -> bool:
    if os.name != "nt":
        return False
    escaped = tmp_profile.replace("'", "''")
    ps = (
        "$p = Get-CimInstance Win32_Process -Filter \"Name='msedge.exe'\" | "
        f"Where-Object {{ $_.CommandLine -and $_.CommandLine.Contains('{escaped}') }}; "
        "if ($p) { 'yes' } else { 'no' }"
    )
    creationflags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=8,
            creationflags=creationflags,
            check=False,
        )
        return res.stdout.strip().lower() == "yes"
    except Exception:
        return False


def _write_local_helper_pages(tmp_profile: str, email: str, auth_url: str, index: int, total: int) -> tuple[str, str]:
    """Write local helper status page + local redirect shim (keeps auth URL off argv)."""
    em = html.escape(email)
    info_html = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>[{index}/{total}] Antigravity Assisted Login</title></head>"
        "<body style='font-family:Segoe UI,sans-serif;max-width:560px;margin:2rem auto;line-height:1.5;color:#111'>"
        f"<h2>[{index}/{total}] Assisted Login: {em}</h2>"
        "<p><strong>Normal unmodified Microsoft Edge</strong> with an isolated temporary profile — your main Edge is untouched.</p>"
        "<ul>"
        "<li>No automation/WebDriver flags are used, so Google treats this as a normal supported browser.</li>"
        "<li>The email is pre-hinted via OAuth <code>login_hint</code>. Enter your password and complete any security-code, reCAPTCHA, QR, or selfie check manually in the Google tab.</li>"
        "<li>After approval, this script automatically exchanges the token, checks live <code>loadCodeAssist</code>, imports/tags via Manager, cleans up, and opens the next account.</li>"
        "<li>Close this isolated Edge window to skip this account.</li>"
        "</ul></body></html>"
    )
    info_path = Path(tmp_profile) / "info.html"
    info_path.write_text(info_html, encoding="utf-8")

    # Meta refresh keeps the OAuth URL/state off the Windows process command line.
    safe_url = html.escape(auth_url, quote=True)
    open_html = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<meta http-equiv='refresh' content='0;url={safe_url}'>"
        "<title>Opening Google Sign-In...</title></head>"
        "<body style='font-family:Segoe UI,sans-serif;padding:2rem'>"
        "<p>Opening Google Sign-In...</p>"
        "</body></html>"
    )
    open_path = Path(tmp_profile) / "open.html"
    open_path.write_text(open_html, encoding="utf-8")
    return info_path.as_uri(), open_path.as_uri()


def _run_edge_oauth_session(
    email: str,
    auth_url: str,
    cb: _OAuthCallbackState,
    *,
    index: int,
    total: int,
    timeout_seconds: int,
) -> str:
    """Open unmodified isolated Edge profile (no WebDriver/CDP) and wait for callback.

    Returns "callback" | "skipped_by_user" | "timeout".
    """
    edge_exe = find_edge_executable()
    tmp_profile = tempfile.mkdtemp(prefix="agy-onboard-")
    proc: subprocess.Popen[Any] | None = None
    try:
        info_uri, open_uri = _write_local_helper_pages(tmp_profile, email, auth_url, index, total)
        proc = subprocess.Popen(
            [
                edge_exe,
                f"--user-data-dir={tmp_profile}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-sync",
                "--new-window",
                info_uri,
                open_uri,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        print(
            f"[{index}/{total}] {email}: opened normal isolated Edge (no automation flags); complete sign-in manually (close window to skip).",
            flush=True,
        )
        deadline = time.time() + timeout_seconds
        seen_alive = False
        exited_at: float | None = None
        while time.time() < deadline:
            if cb.event.is_set():
                return "callback"
            if proc.poll() is None:
                seen_alive = True
                exited_at = None
            else:
                if exited_at is None:
                    exited_at = time.time()
                # Confirm no sibling Edge process is still serving this temp profile.
                if (time.time() - exited_at) >= 3.0 and (seen_alive or not _isolated_edge_running(tmp_profile)):
                    if not _isolated_edge_running(tmp_profile):
                        return "skipped_by_user"
                    exited_at = time.time()
            time.sleep(0.5)
        return "timeout"
    finally:
        if proc is not None:
            _terminate_isolated_edge(proc, tmp_profile)
        time.sleep(0.3)
        shutil.rmtree(tmp_profile, ignore_errors=True)


def run_onboard_batch(
    cfg: RotatorConfig,
    emails: list[str],
    *,
    timeout_seconds: int = 600,
    http_post: HttpPostFn = default_http_post,
) -> list[OnboardResult]:
    if not emails:
        print("No candidate accounts to onboard.", flush=True)
        return []

    client_id, client_secret = load_unified_oauth_credentials(cfg)
    existing_by_email = {
        str(r.get("email") or "").strip().lower(): r for r in load_account_records(cfg)
    }
    results: list[OnboardResult] = []
    total = len(emails)

    for idx, email in enumerate(emails, 1):
        email_low = email.strip().lower()
        print(f"\n[{idx}/{total}] Starting isolated assisted login for {email_low}...", flush=True)
        state = secrets.token_urlsafe(24)
        server, cb, redirect_uri = _start_callback_server(state)
        try:
            auth_url = build_unified_auth_url(client_id, redirect_uri, state, email_low)
            outcome = _run_edge_oauth_session(
                email_low,
                auth_url,
                cb,
                index=idx,
                total=total,
                timeout_seconds=timeout_seconds,
            )
            if outcome != "callback":
                res = OnboardResult(email=email_low, status=outcome, reason=outcome)
            elif cb.error or not cb.code:
                res = OnboardResult(email=email_low, status="oauth_error", reason=cb.error or "missing_code")
            else:
                res = _complete_oauth_and_import(
                    cfg,
                    email_low,
                    client_id=client_id,
                    client_secret=client_secret,
                    code=cb.code,
                    redirect_uri=redirect_uri,
                    existing_record=existing_by_email.get(email_low),
                    http_post=http_post,
                )
        except Exception as exc:
            res = OnboardResult(
                email=email_low,
                status="oauth_error",
                reason=redact_secrets(f"{type(exc).__name__}: {exc}")[:160],
            )
        finally:
            try:
                server.shutdown()
                server.server_close()
            except Exception:
                pass

        results.append(res)
        pct_str = f"{res.gemini_pct * 100:.1f}%" if res.gemini_pct is not None else "-"
        print(
            f"[{idx}/{total}] {email_low} -> {res.status}"
            f"{f' tag={res.tag}' if res.tag else ''} gemini={pct_str} reason={res.reason}",
            flush=True,
        )
        atomic_write_json(
            cfg.last_onboard_report_path,
            {
                "updated_at": time.time(),
                "total": total,
                "completed": idx,
                "results": [asdict(r) for r in results],
            },
        )
    return results


def _complete_oauth_and_import(
    cfg: RotatorConfig,
    expected_email: str,
    *,
    client_id: str,
    client_secret: str,
    code: str,
    redirect_uri: str,
    existing_record: dict[str, Any] | None,
    http_post: HttpPostFn,
) -> OnboardResult:
    tok = _exchange_auth_code(client_id, client_secret, code, redirect_uri)
    access_token = str(tok.get("access_token") or "")
    refresh_token = str(tok.get("refresh_token") or "")
    if not access_token or not refresh_token:
        return OnboardResult(
            email=expected_email,
            status="oauth_error",
            reason="missing access_token or refresh_token (check consent/offline)",
        )

    userinfo = _http_get_json(GOOGLE_USERINFO_URL, {"Authorization": f"Bearer {access_token}"})
    actual_email = str(userinfo.get("email") or "").strip().lower()
    if actual_email != expected_email:
        return OnboardResult(
            email=expected_email,
            status="mismatch",
            reason=f"signed-in email {actual_email!r} != expected {expected_email!r}; skipped import",
        )

    scopes_count = 0
    try:
        ti = _http_get_json(
            f"{GOOGLE_TOKENINFO_URL}?access_token={urllib.parse.quote(access_token)}"
        )
        scopes_count = len(str(ti.get("scope") or "").split())
    except Exception:
        pass

    headers = {
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json",
        "User-Agent": "antigravity",
        "X-Aicode-Account-Track": "consumer",
    }
    lca_st, lca_body = http_post(LOAD_CODE_ASSIST_URL, headers, {"metadata": {"ideType": "ANTIGRAVITY"}})
    q_st, q_body = http_post(QUOTA_SUMMARY_URL, headers, {"project": REQUIRED_PROJECT})
    tag, validation_blocked, reason, current_tier, project_id, gem_frac = classify_account_from_live_check(
        cfg,
        lca_status=lca_st,
        lca_body=lca_body,
        quota_status=q_st,
        quota_body=q_body,
    )

    acc_payload = build_manager_account_payload(
        email=expected_email,
        name=userinfo.get("name"),
        token_resp=tok,
        tag=tag,
        validation_blocked=validation_blocked,
        project_id=project_id,
        existing_record=existing_record,
    )
    ok, imp_msg = _import_and_tag_account(cfg, acc_payload, tag=tag)
    if not ok:
        return OnboardResult(
            email=expected_email,
            status="import_failed",
            tag=tag,
            reason=imp_msg,
            account_id=str(acc_payload["id"]),
            gemini_pct=gem_frac,
            scopes_count=scopes_count,
            project_id=project_id,
            current_tier=current_tier,
        )

    return OnboardResult(
        email=expected_email,
        status="imported",
        tag=tag,
        reason=reason,
        account_id=str(acc_payload["id"]),
        gemini_pct=gem_frac,
        scopes_count=scopes_count,
        project_id=project_id,
        current_tier=current_tier,
    )
