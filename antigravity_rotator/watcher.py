"""Background watcher loop and single-batch rotation executor."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .config import RotatorConfig
from .eligibility import (
    HttpPostFn,
    PoolCheckResult,
    RefreshFn,
    _parse_rfc3339,
    default_http_post,
    default_refresh_account,
    prewarm_next_tokens,
    select_next_account,
)
import json
from .resume import (
    HubInfo,
    RpcCallFn,
    default_rpc_call,
    find_live_hub,
    is_pid_alive,
    list_running_conversations,
    resume_conversation,
    wait_for_new_hub,
)
from .state import (
    append_event,
    load_state,
    read_queued_events,
    save_state,
    single_instance_lock,
)
from .switcher import get_active_app_account, send_toast, switch_app_account


@dataclass
class RotationOutcome:
    action: str  # "noop" | "cooldown_blocked" | "rate_limited" | "no_candidate" | "dry_run_selected" | "switched" | "switch_failed"
    from_email: str | None = None
    to_email: str | None = None
    pool: str = "gemini"
    kind: str = ""
    old_conv_id: str | None = None
    new_conv_id: str | None = None
    message: str = ""
    resumed_conv_ids: list[str] = field(default_factory=list)


def _event_score(ev: dict[str, Any]) -> tuple[int, int, float]:
    cid = str(ev.get("conversationId") or "")
    rcid = str(ev.get("rootConversationId") or "")
    is_root = 1 if (cid and cid == rcid) else 0
    kind_prio = 2 if ev.get("kind") == "quota_exhausted" else 1
    return (is_root, kind_prio, float(ev.get("detected_at") or 0.0))


def _event_root_id(ev: dict[str, Any]) -> str:
    return str(ev.get("rootConversationId") or ev.get("conversationId") or "").strip()


def _group_events_by_root(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Coalesce parent+child Stop errors per rootConversationId, primary first."""
    groups: dict[str, list[dict[str, Any]]] = {}
    unrooted: list[dict[str, Any]] = []
    for ev in events:
        rid = _event_root_id(ev)
        if rid:
            groups.setdefault(rid, []).append(ev)
        else:
            unrooted.append(ev)
    winners = [max(evs, key=_event_score) for evs in groups.values()]
    if not winners and unrooted:
        winners.append(max(unrooted, key=_event_score))
    winners.sort(key=_event_score, reverse=True)
    return winners


def _append_live_snapshot(cfg: RotatorConfig, checked: list[PoolCheckResult], *, now: float) -> None:
    """Persist metadata-only quota snapshot from the watcher's live probe (zero extra API calls)."""
    compact = []
    for res in checked:
        if res.skipped_cooldown or not res.email:
            continue
        rst_ts = _parse_rfc3339(res.gemini_reset_time)
        compact.append(
            {
                "email": res.email,
                "eligible": bool(res.eligible),
                "frac": round(float(res.gemini_fraction), 5) if res.gemini_fraction is not None else None,
                "reset_ts": round(float(rst_ts), 1) if rst_ts is not None else None,
            }
        )
    if not compact:
        return
    snap_path = Path(cfg.state_dir) / "quota-snapshots.jsonl"
    try:
        snap_path.parent.mkdir(parents=True, exist_ok=True)
        with open(snap_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": round(now, 3), "source": "live", "accounts": compact}, ensure_ascii=False) + "\n")
            fh.flush()
    except OSError:
        pass


def process_queued_events(
    cfg: RotatorConfig,
    *,
    dry_run: bool = False,
    wait_debounce: bool = True,
    http_post: HttpPostFn = default_http_post,
    refresh_fn: RefreshFn = default_refresh_account,
    get_active_fn: Callable[[RotatorConfig], str | None] = get_active_app_account,
    switch_fn: Callable[[RotatorConfig, str], tuple[bool, str]] = switch_app_account,
    rpc_call: RpcCallFn = default_rpc_call,
    pid_alive_fn: Callable[[int], bool] = is_pid_alive,
    toast_fn: Callable[[RotatorConfig, str, str], None] = send_toast,
    now_fn: Callable[[], float] = time.time,
) -> RotationOutcome:
    queued = read_queued_events(cfg)
    if not queued:
        return RotationOutcome(action="noop", message="queue empty")

    if wait_debounce and cfg.debounce_seconds > 0:
        time.sleep(cfg.debounce_seconds)
        queued = read_queued_events(cfg)
        if not queued:
            return RotationOutcome(action="noop", message="queue empty after debounce")

    paths = [p for p, _ in queued]
    events = [ev for _, ev in queued]
    grouped_events = _group_events_by_root(events)
    primary = grouped_events[0]

    # Remove consumed queue entries before running slow steps (unless dry_run)
    if not dry_run:
        for p in paths:
            p.unlink(missing_ok=True)

    now = now_fn()
    pool = str(primary.get("pool") or "gemini")
    kind = str(primary.get("kind") or "quota_exhausted")
    old_conv = _event_root_id(primary) or None
    current_email = get_active_fn(cfg)
    state = load_state(cfg)

    if not cfg.enabled and not dry_run:
        return RotationOutcome(action="noop", message="auto-rotate disabled")

    # Safety circuit breakers
    if not dry_run:
        elapsed = now - state.last_rotation_ts
        if state.last_rotation_ts > 0 and elapsed < cfg.cooldown_seconds:
            remaining = int(cfg.cooldown_seconds - elapsed)
            switch_cutoff = max(state.last_switch_completed_ts, state.last_rotation_ts) + 2.0
            late_resumed: list[dict[str, Any]] = []
            handoffs_saved: list[str] = []
            live_hub: HubInfo | None = None
            checked_hub = False
            for ev in grouped_events:
                cid = _event_root_id(ev)
                if not cid or state.was_resumed(cid, target_email=current_email, now=now):
                    continue
                detected_at = float(ev.get("detected_at") or 0.0)
                is_pre_switch = detected_at > 0 and detected_at <= switch_cutoff
                if is_pre_switch and cfg.resume_enabled and cfg.resume_mode == "create-handoff":
                    if not checked_hub:
                        live_hub = find_live_hub(Path(cfg.daemon_dir), pid_alive_fn=pid_alive_fn)
                        checked_hub = True
                    new_id, r_msg = resume_conversation(
                        cfg,
                        live_hub,
                        ev,
                        old_email=None,
                        new_email=current_email or "active",
                        write_last_handoff=(ev is primary),
                        rpc_call=rpc_call,
                    )
                    if new_id:
                        state.record_resumed(cid, new_id, target_email=current_email or "", now=now)
                        late_resumed.append({"old_conv": cid, "new_conv": new_id, "kind": ev.get("kind"), "msg": r_msg})
                    else:
                        handoffs_saved.append(cid)
                else:
                    # Do not auto-resume a post-switch failure onto the same account; preserve its handoff only.
                    resume_conversation(
                        cfg,
                        None,
                        ev,
                        old_email=current_email,
                        new_email=current_email or "active",
                        write_last_handoff=(ev is primary),
                        rpc_call=rpc_call,
                    )
                    handoffs_saved.append(cid)
            if late_resumed:
                save_state(cfg, state, now=now)
            extras = []
            if late_resumed:
                extras.append(f"resumed {len(late_resumed)} late pre-switch session(s)")
            if handoffs_saved:
                extras.append(f"saved {len(handoffs_saved)} handoff(s)")
            msg = f"cooldown active ({remaining}s remaining)" + (f"; {', '.join(extras)}" if extras else "")
            ev_record: dict[str, Any] = {"action": "cooldown_blocked", "from": current_email, "pool": pool, "msg": msg}
            if late_resumed:
                ev_record["resumed_sessions"] = late_resumed
            if handoffs_saved:
                ev_record["handoffs_saved"] = handoffs_saved
            append_event(cfg, ev_record)
            return RotationOutcome(
                action="cooldown_blocked",
                from_email=current_email,
                pool=pool,
                kind=kind,
                old_conv_id=old_conv,
                new_conv_id=late_resumed[0]["new_conv"] if late_resumed else None,
                message=msg,
                resumed_conv_ids=[r["new_conv"] for r in late_resumed],
            )
        if state.rotations_in_last_hour(now) >= cfg.max_rotations_per_hour:
            msg = f"rate limit reached ({cfg.max_rotations_per_hour} rotations/hour)"
            append_event(cfg, {"action": "rate_limited", "from": current_email, "pool": pool, "msg": msg})
            toast_fn(cfg, "Antigravity Auto-Rotate paused", msg)
            return RotationOutcome(action="rate_limited", from_email=current_email, pool=pool, kind=kind, old_conv_id=old_conv, message=msg)

    # Mark source account exhausted/ineligible for every distinct failure in this batch
    if current_email:
        for ev in grouped_events:
            ev_kind = str(ev.get("kind") or kind)
            ev_pool = str(ev.get("pool") or pool)
            if ev_kind == "ineligible_403":
                state.mark_ineligible(current_email, now + cfg.ineligible_cooldown_seconds)
            elif ev_kind == "quota_exhausted":
                reset_s = ev.get("reset_in_seconds")
                cd = int(reset_s) if isinstance(reset_s, (int, float)) and reset_s > 0 else cfg.default_exhausted_cooldown_seconds
                state.mark_exhausted(current_email, ev_pool, now + cd)

    if not dry_run:
        toast_fn(
            cfg,
            "Antigravity Auto-Rotate",
            f"{kind} on {current_email or 'active'} — picking next {pool} account...",
        )

    selected, _checked = select_next_account(
        cfg,
        state,
        current_email=current_email,
        pool=pool,
        http_post=http_post,
        refresh_fn=refresh_fn,
        now=now,
    )
    if not dry_run and _checked:
        _append_live_snapshot(cfg, _checked, now=now)

    if selected is None:
        if not dry_run:
            save_state(cfg, state, now=now)
            msg = f"no eligible account available with >= {cfg.min_quota_fraction*100:.0f}% {pool} quota"
            append_event(cfg, {"action": "no_candidate", "from": current_email, "pool": pool, "kind": kind, "msg": msg})
            toast_fn(cfg, "Antigravity Auto-Rotate", msg)
        else:
            msg = f"dry-run: no eligible account available for {pool}"
        return RotationOutcome(action="no_candidate", from_email=current_email, pool=pool, kind=kind, old_conv_id=old_conv, message=msg)

    pct = (selected.pool_fraction(pool) or 0.0) * 100.0
    if dry_run:
        # Build handoff preview without touching state, Desktop, or ConversationService
        old_hub_dr = find_live_hub(Path(cfg.daemon_dir), pid_alive_fn=pid_alive_fn)
        queued_ids = {_event_root_id(ev) for ev in grouped_events if _event_root_id(ev)}
        running_dr = (
            list_running_conversations(old_hub_dr, cfg=cfg, exclude_ids=queued_ids, rpc_call=rpc_call)
            if (cfg.resume_enabled and cfg.resume_running_sessions)
            else []
        )
        _, resume_msg = resume_conversation(
            cfg,
            None,
            primary,
            old_email=current_email,
            new_email=selected.email,
            rpc_call=rpc_call,
        )
        total_targets = len(grouped_events) + len(running_dr)
        return RotationOutcome(
            action="dry_run_selected",
            from_email=current_email,
            to_email=selected.email,
            pool=pool,
            kind=kind,
            old_conv_id=old_conv,
            message=f"would switch {current_email} -> {selected.email} ({pool}={pct:.1f}%, {resume_msg}, sessions={total_targets})",
        )

    old_hub: HubInfo | None = find_live_hub(Path(cfg.daemon_dir), pid_alive_fn=pid_alive_fn)
    old_pid = old_hub.pid if old_hub else None
    queued_ids = {_event_root_id(ev) for ev in grouped_events if _event_root_id(ev)}
    running_events: list[dict[str, Any]] = []
    if cfg.resume_enabled and cfg.resume_running_sessions and old_hub is not None:
        running_events = list_running_conversations(
            old_hub,
            cfg=cfg,
            exclude_ids=queued_ids,
            rpc_call=rpc_call,
        )
    targets = grouped_events + running_events

    ok, sw_msg = switch_fn(cfg, selected.email)
    if not ok:
        save_state(cfg, state, now=now)
        append_event(
            cfg,
            {
                "action": "switch_failed",
                "from": current_email,
                "to": selected.email,
                "pool": pool,
                "kind": kind,
                "msg": sw_msg,
            },
        )
        toast_fn(cfg, "Antigravity Auto-Rotate failed", sw_msg)
        return RotationOutcome(
            action="switch_failed",
            from_email=current_email,
            to_email=selected.email,
            pool=pool,
            kind=kind,
            old_conv_id=old_conv,
            message=sw_msg,
        )

    switch_completed_ts = now_fn()
    new_conv_id: str | None = None
    resume_msg = "resume skipped"
    resumed_sessions: list[dict[str, Any]] = []
    seen_cids: set[str] = set()
    pending_targets: list[dict[str, Any]] = []
    for ev in targets:
        cid = _event_root_id(ev)
        if cid and (
            cid in seen_cids
            or state.was_resumed(cid, from_email=current_email, target_email=selected.email, now=switch_completed_ts)
        ):
            continue
        if cid:
            seen_cids.add(cid)
        pending_targets.append(ev)

    if cfg.resume_enabled and pending_targets:
        new_hub = wait_for_new_hub(
            cfg,
            exclude_pid=old_pid,
            rpc_call=rpc_call,
            pid_alive_fn=pid_alive_fn,
        )
        msgs: list[str] = []
        for idx, ev in enumerate(pending_targets):
            cid = _event_root_id(ev)
            ev_new_id, ev_msg = resume_conversation(
                cfg,
                new_hub,
                ev,
                old_email=current_email,
                new_email=selected.email,
                write_last_handoff=(ev is primary or idx == 0),
                rpc_call=rpc_call,
            )
            resumed_sessions.append(
                {
                    "old_conv": cid or None,
                    "new_conv": ev_new_id,
                    "kind": str(ev.get("kind") or kind),
                    "msg": ev_msg,
                }
            )
            msgs.append(ev_msg)
            if ev is primary:
                new_conv_id = ev_new_id
        created_count = sum(1 for r in resumed_sessions if r["new_conv"])
        if len(pending_targets) == 1:
            resume_msg = msgs[0]
        else:
            resume_msg = f"resumed {created_count}/{len(pending_targets)} sessions ({'; '.join(msgs[:3])})"
    elif cfg.resume_enabled:
        resume_msg = "already resumed previously"

    state.record_rotation(
        from_email=current_email,
        to_email=selected.email,
        kind=kind,
        pool=pool,
        old_conv_id=old_conv,
        new_conv_id=new_conv_id,
        now=now,
        switch_completed_ts=switch_completed_ts,
    )
    for r in resumed_sessions:
        if r["old_conv"] and r["new_conv"] and r["old_conv"] != old_conv:
            state.record_resumed(
                r["old_conv"],
                r["new_conv"],
                target_email=selected.email,
                from_email=current_email,
                now=switch_completed_ts,
            )
    save_state(cfg, state, now=now)

    resumed_ids = [r["new_conv"] for r in resumed_sessions if r["new_conv"]]
    summary = f"rotated {current_email} -> {selected.email} ({pool}={pct:.1f}%); {resume_msg}"
    append_event(
        cfg,
        {
            "action": "switched",
            "from": current_email,
            "to": selected.email,
            "pool": pool,
            "kind": kind,
            "pool_pct": round(pct, 2),
            "old_conv": old_conv,
            "new_conv": new_conv_id,
            "resumed_sessions": resumed_sessions,
            "msg": summary,
        },
    )
    toast_detail = f"{current_email} -> {selected.email} ({pool} {pct:.1f}%)"
    if len(resumed_ids) > 1:
        toast_detail += f", {len(resumed_ids)} resumed"
    toast_fn(cfg, "Antigravity rotated", toast_detail)
    return RotationOutcome(
        action="switched",
        from_email=current_email,
        to_email=selected.email,
        pool=pool,
        kind=kind,
        old_conv_id=old_conv,
        new_conv_id=new_conv_id,
        message=summary,
        resumed_conv_ids=resumed_ids,
    )


def run_watcher(cfg: RotatorConfig) -> int:
    cfg.watcher_log_path.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        filename=str(cfg.watcher_log_path),
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    with single_instance_lock(cfg.lock_path) as acquired:
        if not acquired:
            logging.info("Another watcher instance already holds %s; exiting.", cfg.lock_path)
            return 0
        logging.info("Watcher started (state_dir=%s)", cfg.state_dir)
        next_prewarm_at = time.time() + 15.0
        while True:
            try:
                outcome = process_queued_events(cfg)
                if outcome.action != "noop":
                    logging.info("Outcome: %s | %s", outcome.action, outcome.message)
                elif cfg.enabled and cfg.prewarm_enabled and time.time() >= next_prewarm_at:
                    next_prewarm_at = time.time() + max(300, int(cfg.prewarm_interval_seconds))
                    try:
                        active = get_active_app_account(cfg)
                        refreshed = prewarm_next_tokens(cfg, load_state(cfg), current_email=active)
                        if refreshed:
                            logging.info("Pre-warmed %d token(s): %s", len(refreshed), ", ".join(refreshed))
                    except Exception as pw_exc:
                        logging.warning("Pre-warm skipped: %s", pw_exc)
            except Exception as exc:
                logging.exception("Unhandled error in watcher loop: %s", exc)
            time.sleep(max(0.2, cfg.poll_interval_seconds))
