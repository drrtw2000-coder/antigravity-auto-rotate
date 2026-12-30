"""Live read-only loadCodeAssist eligibility gate and quota pool selector."""

from __future__ import annotations

import json
import subprocess
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import RotatorConfig
from .state import RotatorState

LOAD_CODE_ASSIST_URL = "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist"
QUOTA_SUMMARY_URL = "https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary"
REQUIRED_PROJECT = "aicode-consumers"
REQUIRED_TIER = "free-tier"
READY_SHORT_CIRCUIT_FRACTION = 0.99


@dataclass
class AccountCandidate:
    id: str
    email: str
    tags: list[str]
    project_id: str | None
    oauth_client_key: str | None
    disabled: bool
    banned: bool
    validation_blocked: bool
    expiry_timestamp: float
    has_access_token: bool
    tag_rank: int  # 0=ready, 1=eligible, 2=untagged-with-project


@dataclass
class PoolCheckResult:
    email: str
    account_id: str
    tags: list[str]
    eligible: bool
    reason: str
    current_tier: str | None = None
    project_id: str | None = None
    gemini_fraction: float | None = None
    gemini_reset_time: str | None = None
    three_p_fraction: float | None = None
    three_p_reset_time: str | None = None
    token_refreshed: bool = False
    skipped_cooldown: bool = False

    def pool_fraction(self, pool: str) -> float | None:
        return self.three_p_fraction if pool == "3p" else self.gemini_fraction

    def pool_reset_time(self, pool: str) -> str | None:
        return self.three_p_reset_time if pool == "3p" else self.gemini_reset_time


HttpPostFn = Callable[[str, dict[str, str], dict[str, Any]], tuple[int, dict[str, Any]]]
RefreshFn = Callable[[RotatorConfig, str], bool]


def default_http_post(url: str, headers: dict[str, str], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip().startswith("{") else {}
    except urllib.error.HTTPError as err:
        try:
            raw = err.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip().startswith("{") else {"raw": raw[:200]}
        except Exception:
            parsed = {}
        return err.code, parsed
    except Exception as exc:
        return -1, {"error": {"message": f"{type(exc).__name__}: {exc}"}}


def default_refresh_account(cfg: RotatorConfig, account_id: str) -> bool:
    """Refresh an account's access token via official am.exe (no client secrets in repo)."""
    am_path = Path(cfg.am_exe)
    if not am_path.is_file():
        return False
    creationflags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    try:
        res = subprocess.run(
            [str(am_path), "refresh", account_id],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=cfg.refresh_timeout_seconds,
            creationflags=creationflags,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _norm_expiry(val: Any) -> float:
    try:
        num = float(val or 0)
    except (TypeError, ValueError):
        return 0.0
    if num > 1e12:
        num /= 1000.0
    return num


def _parse_rfc3339(ts: str | None) -> float | None:
    if not ts:
        return None
    try:
        s = ts.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).astimezone(timezone.utc).timestamp()
    except ValueError:
        return None


def load_account_records(cfg: RotatorConfig) -> list[dict[str, Any]]:
    acc_dir = Path(cfg.accounts_dir)
    if not acc_dir.is_dir():
        return []
    records: list[dict[str, Any]] = []
    for path in sorted(acc_dir.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("email"):
                records.append(data)
        except (OSError, json.JSONDecodeError):
            continue
    return records


def filter_candidates(records: list[dict[str, Any]], cfg: RotatorConfig) -> list[AccountCandidate]:
    allowed = {t.lower() for t in cfg.allowed_tags}
    blocked = {t.lower() for t in cfg.blocked_tags}
    excluded = {e.lower() for e in cfg.excluded_emails}
    out: list[AccountCandidate] = []

    for rec in records:
        email = str(rec.get("email") or "").strip()
        if not email or email.lower() in excluded:
            continue
        if rec.get("disabled") or rec.get("banned") or rec.get("validation_blocked"):
            continue
        tags = [str(t) for t in (rec.get("tags") or [])]
        tags_low = {t.lower() for t in tags}
        if tags_low & blocked:
            continue

        tok = rec.get("token") or {}
        ckey = tok.get("oauth_client_key")
        proj = tok.get("project_id")

        if "ready" in tags_low:
            rank = 0
        elif tags_low & allowed:
            rank = 1
        elif (
            cfg.include_untagged_with_project
            and not tags_low
            and ckey == "antigravity_unified"
            and proj == REQUIRED_PROJECT
        ):
            rank = 2
        else:
            continue

        out.append(
            AccountCandidate(
                id=str(rec.get("id") or ""),
                email=email,
                tags=tags,
                project_id=proj,
                oauth_client_key=ckey,
                disabled=bool(rec.get("disabled")),
                banned=bool(rec.get("banned")),
                validation_blocked=bool(rec.get("validation_blocked")),
                expiry_timestamp=_norm_expiry(tok.get("expiry_timestamp")),
                has_access_token=bool(tok.get("access_token")),
                tag_rank=rank,
            )
        )

    out.sort(key=lambda c: (c.tag_rank, c.email.lower()))
    return out


def parse_load_code_assist(status: int, body: dict[str, Any]) -> tuple[bool, str, str | None, str | None]:
    """Return (eligible, reason, current_tier_id, project_id)."""
    if status != 200:
        err = (body.get("error") or {}).get("message") or f"HTTP {status}"
        return False, f"loadCodeAssist HTTP {status}: {str(err)[:120]}", None, None

    current_tier = (body.get("currentTier") or {}).get("id")
    project_id = body.get("cloudaicompanionProject")
    ineligible = body.get("ineligibleTiers") or []
    reasons = [str(t.get("reasonCode") or "") for t in ineligible if isinstance(t, dict)]

    if "VALIDATION_REQUIRED" in reasons:
        return False, "VALIDATION_REQUIRED", current_tier, project_id
    if current_tier != REQUIRED_TIER:
        return False, f"currentTier={current_tier!r} (expected {REQUIRED_TIER!r})", current_tier, project_id
    if project_id != REQUIRED_PROJECT:
        return False, f"project={project_id!r} (expected {REQUIRED_PROJECT!r})", current_tier, project_id
    return True, "eligible", current_tier, project_id


def parse_quota_summary(body: dict[str, Any]) -> tuple[float | None, str | None, float | None, str | None]:
    """Return (gemini_fraction, gemini_reset, three_p_fraction, three_p_reset)."""
    gem_vals: list[float] = []
    gem_resets: list[tuple[float, str]] = []
    tp_vals: list[float] = []
    tp_resets: list[tuple[float, str]] = []

    for grp in body.get("groups") or []:
        if not isinstance(grp, dict):
            continue
        name = str(grp.get("displayName") or "").lower()
        is_3p = any(k in name for k in ("claude", "gpt", "3p"))
        is_gem = "gemini" in name and "argon" not in name
        for b in grp.get("buckets") or []:
            if not isinstance(b, dict):
                continue
            bid = str(b.get("bucketId") or "").lower()
            frac = b.get("remainingFraction")
            if frac is None:
                continue
            try:
                fval = float(frac)
            except (TypeError, ValueError):
                continue
            rst = b.get("resetTime")
            rst_ts = _parse_rfc3339(rst) if isinstance(rst, str) else None
            if is_3p or bid.startswith("3p-"):
                tp_vals.append(fval)
                if rst_ts is not None and isinstance(rst, str):
                    tp_resets.append((rst_ts, rst))
            elif is_gem or bid.startswith("gemini-"):
                gem_vals.append(fval)
                if rst_ts is not None and isinstance(rst, str):
                    gem_resets.append((rst_ts, rst))

    gem_frac = min(gem_vals) if gem_vals else None
    tp_frac = min(tp_vals) if tp_vals else None
    gem_reset = min(gem_resets, key=lambda x: x[0])[1] if gem_resets else None
    tp_reset = min(tp_resets, key=lambda x: x[0])[1] if tp_resets else None
    return gem_frac, gem_reset, tp_frac, tp_reset


def _read_account_token(cfg: RotatorConfig, account_id: str) -> tuple[str | None, float]:
    path = Path(cfg.accounts_dir) / f"{account_id}.json"
    if not path.is_file():
        return None, 0.0
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        tok = data.get("token") or {}
        return tok.get("access_token"), _norm_expiry(tok.get("expiry_timestamp"))
    except (OSError, json.JSONDecodeError):
        return None, 0.0


def check_account_live(
    cand: AccountCandidate,
    cfg: RotatorConfig,
    *,
    http_post: HttpPostFn = default_http_post,
    refresh_fn: RefreshFn = default_refresh_account,
    now: float | None = None,
) -> PoolCheckResult:
    now = time.time() if now is None else now
    access_token, exp = _read_account_token(cfg, cand.id)
    refreshed = False

    if not access_token or (exp - now) < cfg.token_min_ttl_seconds:
        if cand.id and refresh_fn(cfg, cand.id):
            refreshed = True
            access_token, exp = _read_account_token(cfg, cand.id)
        if not access_token:
            return PoolCheckResult(
                email=cand.email,
                account_id=cand.id,
                tags=cand.tags,
                eligible=False,
                reason="missing or unrefreshable access token",
                token_refreshed=refreshed,
            )

    headers = {
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json",
        "User-Agent": "antigravity",
        "X-Aicode-Account-Track": "consumer",
    }

    if cfg.verify_live_load_code_assist:
        st, body = http_post(LOAD_CODE_ASSIST_URL, headers, {"metadata": {"ideType": "ANTIGRAVITY"}})
        # Self-heal unexpired-looking access tokens invalidated server-side (HTTP 401).
        if st == 401 and not refreshed and cand.id and refresh_fn(cfg, cand.id):
            refreshed = True
            access_token, exp = _read_account_token(cfg, cand.id)
            if access_token:
                headers["Authorization"] = f"Bearer {access_token}"
                st, body = http_post(LOAD_CODE_ASSIST_URL, headers, {"metadata": {"ideType": "ANTIGRAVITY"}})
        ok, reason, ct, proj = parse_load_code_assist(st, body)
        if not ok:
            return PoolCheckResult(
                email=cand.email,
                account_id=cand.id,
                tags=cand.tags,
                eligible=False,
                reason=reason,
                current_tier=ct,
                project_id=proj,
                token_refreshed=refreshed,
            )
    else:
        ct, proj = REQUIRED_TIER, cand.project_id

    q_st, q_body = http_post(QUOTA_SUMMARY_URL, headers, {"project": REQUIRED_PROJECT})
    if q_st != 200:
        return PoolCheckResult(
            email=cand.email,
            account_id=cand.id,
            tags=cand.tags,
            eligible=False,
            reason=f"retrieveUserQuotaSummary HTTP {q_st}",
            current_tier=ct,
            project_id=proj,
            token_refreshed=refreshed,
        )

    gf, gr, tf, tr = parse_quota_summary(q_body)
    return PoolCheckResult(
        email=cand.email,
        account_id=cand.id,
        tags=cand.tags,
        eligible=True,
        reason="eligible",
        current_tier=ct,
        project_id=proj,
        gemini_fraction=gf,
        gemini_reset_time=gr,
        three_p_fraction=tf,
        three_p_reset_time=tr,
        token_refreshed=refreshed,
    )


def inspect_pool(
    cfg: RotatorConfig,
    *,
    http_post: HttpPostFn = default_http_post,
    refresh_fn: RefreshFn = default_refresh_account,
    now: float | None = None,
) -> list[PoolCheckResult]:
    records = load_account_records(cfg)
    candidates = filter_candidates(records, cfg)
    return [
        check_account_live(c, cfg, http_post=http_post, refresh_fn=refresh_fn, now=now)
        for c in candidates
    ]


def select_next_account(
    cfg: RotatorConfig,
    state: RotatorState,
    *,
    current_email: str | None,
    pool: str,
    http_post: HttpPostFn = default_http_post,
    refresh_fn: RefreshFn = default_refresh_account,
    now: float | None = None,
    short_circuit_ready_fraction: float | None = READY_SHORT_CIRCUIT_FRACTION,
) -> tuple[PoolCheckResult | None, list[PoolCheckResult]]:
    """Select best live-verified eligible account excluding current & cooled-down accounts.

    In `max-quota` mode, checks fresh-token candidates first within each tag rank
    and returns immediately once a `ready` (tag_rank=0) account meets
    `short_circuit_ready_fraction` (default 99%) instead of scanning the whole pool.
    """
    now = time.time() if now is None else now
    records = load_account_records(cfg)
    candidates = filter_candidates(records, cfg)
    if cfg.strategy == "max-quota":
        candidates.sort(
            key=lambda c: (
                c.tag_rank,
                0 if (c.has_access_token and (c.expiry_timestamp - now) >= cfg.token_min_ttl_seconds) else 1,
                c.email.lower(),
            )
        )
    checked: list[PoolCheckResult] = []
    viable: list[tuple[AccountCandidate, PoolCheckResult]] = []
    exhausted_skipped: list[AccountCandidate] = []

    current_low = (current_email or "").lower()
    use_parallel = cfg.strategy == "expiring-soon" or short_circuit_ready_fraction is None

    def _evaluate_result(cand: AccountCandidate, res: PoolCheckResult) -> bool:
        checked.append(res)
        if not res.eligible:
            if res.reason == "VALIDATION_REQUIRED" or res.reason.startswith("currentTier="):
                state.mark_ineligible(cand.email, now + cfg.ineligible_cooldown_seconds)
            return False
        frac = res.pool_fraction(pool)
        if frac is None or frac < cfg.min_quota_fraction:
            rst_ts = _parse_rfc3339(res.pool_reset_time(pool))
            until = rst_ts if (rst_ts and rst_ts > now) else (now + cfg.default_exhausted_cooldown_seconds)
            state.mark_exhausted(cand.email, pool, until)
            return False
        viable.append((cand, res))
        return True

    to_probe: list[AccountCandidate] = []
    for cand in candidates:
        if cand.email.lower() == current_low:
            continue
        if state.is_ineligible(cand.email, now):
            checked.append(
                PoolCheckResult(
                    email=cand.email,
                    account_id=cand.id,
                    tags=cand.tags,
                    eligible=False,
                    reason="cooldown",
                    skipped_cooldown=True,
                )
            )
            continue
        if state.is_exhausted(cand.email, pool, now):
            exhausted_skipped.append(cand)
            checked.append(
                PoolCheckResult(
                    email=cand.email,
                    account_id=cand.id,
                    tags=cand.tags,
                    eligible=False,
                    reason="cooldown",
                    skipped_cooldown=True,
                )
            )
            continue
        to_probe.append(cand)

    if use_parallel and len(to_probe) > 1:
        refresh_lock = threading.Lock()

        def _locked_refresh(c: RotatorConfig, account_id: str) -> bool:
            with refresh_lock:
                return refresh_fn(c, account_id)

        workers = min(8, len(to_probe))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            results = list(
                executor.map(
                    lambda c: check_account_live(
                        c,
                        cfg,
                        http_post=http_post,
                        refresh_fn=_locked_refresh,
                        now=now,
                    ),
                    to_probe,
                )
            )
        for cand, res in zip(to_probe, results):
            _evaluate_result(cand, res)
    else:
        for cand in to_probe:
            res = check_account_live(cand, cfg, http_post=http_post, refresh_fn=refresh_fn, now=now)
            if _evaluate_result(cand, res):
                frac = res.pool_fraction(pool) or 0.0
                if (
                    cfg.strategy == "max-quota"
                    and short_circuit_ready_fraction is not None
                    and cand.tag_rank == 0
                    and frac >= short_circuit_ready_fraction
                ):
                    return res, checked

    # Self-heal if Google reset quotas earlier than recorded `resetTime`:
    # when no non-cooled candidate is viable, re-probe exhausted-cooled accounts live once.
    if not viable and exhausted_skipped:
        for cand in exhausted_skipped:
            res = check_account_live(cand, cfg, http_post=http_post, refresh_fn=refresh_fn, now=now)
            checked.append(res)
            if not res.eligible:
                if res.reason == "VALIDATION_REQUIRED" or res.reason.startswith("currentTier="):
                    state.mark_ineligible(cand.email, now + cfg.ineligible_cooldown_seconds)
                continue
            frac = res.pool_fraction(pool)
            if frac is None or frac < cfg.min_quota_fraction:
                continue
            # Live quota recovered early — clear stale cooldown for this pool.
            bucket = state.exhausted_until.get(cand.email.lower())
            if bucket and pool in bucket:
                bucket.pop(pool, None)
                if not bucket:
                    state.exhausted_until.pop(cand.email.lower(), None)
            if (
                cfg.strategy == "max-quota"
                and short_circuit_ready_fraction is not None
                and cand.tag_rank == 0
                and frac >= short_circuit_ready_fraction
            ):
                return res, checked
            viable.append((cand, res))

    if not viable:
        return None, checked

    def sort_key(item: tuple[AccountCandidate, PoolCheckResult]) -> tuple[Any, ...]:
        cand, res = item
        frac = res.pool_fraction(pool) or 0.0
        rst_ts = _parse_rfc3339(res.pool_reset_time(pool)) or float("inf")
        if cfg.strategy == "expiring-soon":
            return (rst_ts, -frac, cand.tag_rank, cand.email.lower())
        # Default: max-quota, tie-break by tag priority, then expiring soonest
        return (-frac, cand.tag_rank, rst_ts, cand.email.lower())

    viable.sort(key=sort_key)
    return viable[0][1], checked


def _cached_gemini_reset_ts(record: dict[str, Any]) -> float:
    q = record.get("quota") or {}
    if not isinstance(q, dict):
        return float("inf")
    resets: list[float] = []
    for grp in q.get("quota_groups") or []:
        if not isinstance(grp, dict):
            continue
        dname = str(grp.get("display_name") or grp.get("displayName") or "").lower()
        if "gemini" not in dname or "argon" in dname:
            continue
        for b in grp.get("buckets") or []:
            if not isinstance(b, dict):
                continue
            rt = b.get("reset_time") or b.get("resetTime")
            rts = _parse_rfc3339(rt) if isinstance(rt, str) else None
            if rts is not None:
                resets.append(rts)
    return min(resets) if resets else float("inf")


def prewarm_next_tokens(
    cfg: RotatorConfig,
    state: RotatorState,
    *,
    current_email: str | None = None,
    refresh_fn: RefreshFn = default_refresh_account,
    now: float | None = None,
) -> list[str]:
    """Refresh access tokens for the top soonest-expiring candidates when idle."""
    if not cfg.prewarm_enabled or cfg.prewarm_top_n <= 0:
        return []
    now = time.time() if now is None else now
    records = load_account_records(cfg)
    rec_by_email = {str(r.get("email") or "").lower(): r for r in records if r.get("email")}
    candidates = filter_candidates(records, cfg)
    current_low = (current_email or "").lower()

    ranked: list[tuple[tuple[float, int, str], AccountCandidate]] = []
    for cand in candidates:
        em_low = cand.email.lower()
        if em_low == current_low:
            continue
        if state.is_ineligible(cand.email, now) or state.is_exhausted(cand.email, "gemini", now):
            continue
        rec = rec_by_email.get(em_low) or {}
        groups = (rec.get("quota") or {}).get("quota_groups")
        # Skip accounts whose cached quota_groups is explicitly empty (likely VALIDATION_REQUIRED).
        if isinstance(groups, list) and len(groups) == 0:
            continue
        rst_ts = _cached_gemini_reset_ts(rec)
        sort_key = (rst_ts, cand.tag_rank, em_low) if cfg.strategy == "expiring-soon" else (float(cand.tag_rank), rst_ts, em_low)
        ranked.append((sort_key, cand))

    ranked.sort(key=lambda item: item[0])
    refreshed: list[str] = []
    for _, cand in ranked[: cfg.prewarm_top_n]:
        if (cand.expiry_timestamp - now) >= cfg.prewarm_min_ttl_seconds and cand.has_access_token:
            continue
        if cand.id and refresh_fn(cfg, cand.id):
            refreshed.append(cand.email)
    return refreshed
