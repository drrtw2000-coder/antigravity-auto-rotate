"""Atomic state, event queue, audit log, and single-instance OS lock."""

from __future__ import annotations

import json
import os
import random
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .config import RotatorConfig


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{random.randint(1000, 9999)}.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def atomic_write_json(path: Path, obj: Any) -> None:
    atomic_write_text(path, json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


@dataclass
class RotatorState:
    # email -> {"gemini": epoch_ts, "3p": epoch_ts}
    exhausted_until: dict[str, dict[str, float]] = field(default_factory=dict)
    # email -> epoch_ts
    ineligible_until: dict[str, float] = field(default_factory=dict)
    # recent switch records [{"at": epoch, "from": ..., "to": ..., "kind": ..., "pool": ..., "old_conv": ..., "new_conv": ...}]
    rotation_history: list[dict[str, Any]] = field(default_factory=list)
    # old_conversation_id -> {"new_conversation_id": ..., "at": epoch, "target_email": ...}
    resumed_conversations: dict[str, dict[str, Any]] = field(default_factory=dict)
    last_rotation_ts: float = 0.0
    last_switch_completed_ts: float = 0.0

    def is_exhausted(self, email: str, pool: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        until = (self.exhausted_until.get(email.lower()) or {}).get(pool, 0.0)
        return until > now

    def mark_exhausted(self, email: str, pool: str, until_ts: float) -> None:
        key = email.lower()
        bucket = self.exhausted_until.setdefault(key, {})
        bucket[pool] = max(bucket.get(pool, 0.0), until_ts)

    def is_ineligible(self, email: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return self.ineligible_until.get(email.lower(), 0.0) > now

    def mark_ineligible(self, email: str, until_ts: float) -> None:
        key = email.lower()
        self.ineligible_until[key] = max(self.ineligible_until.get(key, 0.0), until_ts)

    def clear_cooldowns(self) -> None:
        self.exhausted_until.clear()
        self.ineligible_until.clear()

    def rotations_in_last_hour(self, now: float | None = None) -> int:
        now = time.time() if now is None else now
        cutoff = now - 3600.0
        return sum(1 for r in self.rotation_history if float(r.get("at", 0.0)) >= cutoff)

    def was_resumed(
        self,
        old_conv_id: str,
        *,
        from_email: str | None = None,
        target_email: str | None = None,
        now: float | None = None,
        same_account_ttl_seconds: float = 3600.0,
        legacy_ttl_seconds: float = 600.0,
    ) -> bool:
        """Prevent duplicate resumes for the same switch while allowing re-resume across accounts."""
        if not old_conv_id:
            return False
        entry = self.resumed_conversations.get(old_conv_id)
        if not isinstance(entry, dict):
            return False
        now = time.time() if now is None else now
        age = max(0.0, now - float(entry.get("at") or 0.0))
        prev_target = str(entry.get("target_email") or "").strip().lower()
        prev_from = str(entry.get("from_email") or "").strip().lower()

        if target_email and prev_target and prev_target == target_email.strip().lower():
            return age < same_account_ttl_seconds
        if from_email and prev_from:
            return prev_from == from_email.strip().lower() and age < same_account_ttl_seconds
        return age < legacy_ttl_seconds

    def record_resumed(
        self,
        old_conv_id: str,
        new_conv_id: str,
        *,
        target_email: str,
        from_email: str | None = None,
        now: float | None = None,
    ) -> None:
        now = time.time() if now is None else now
        if old_conv_id and new_conv_id:
            rec: dict[str, Any] = {
                "new_conversation_id": new_conv_id,
                "at": now,
                "target_email": target_email,
            }
            if from_email:
                rec["from_email"] = from_email
            self.resumed_conversations[old_conv_id] = rec
        # Prune resumed entries older than 7 days
        week_ago = now - 7 * 86400
        self.resumed_conversations = {
            k: v
            for k, v in self.resumed_conversations.items()
            if float(v.get("at", 0.0)) >= week_ago
        }

    def record_rotation(
        self,
        *,
        from_email: str | None,
        to_email: str,
        kind: str,
        pool: str,
        old_conv_id: str | None,
        new_conv_id: str | None,
        now: float | None = None,
        switch_completed_ts: float | None = None,
    ) -> None:
        now = time.time() if now is None else now
        completed = now if switch_completed_ts is None else switch_completed_ts
        self.last_rotation_ts = now
        self.last_switch_completed_ts = max(self.last_switch_completed_ts, completed)
        self.rotation_history.append(
            {
                "at": now,
                "from": from_email,
                "to": to_email,
                "kind": kind,
                "pool": pool,
                "old_conv": old_conv_id,
                "new_conv": new_conv_id,
            }
        )
        # Keep bounded history
        if len(self.rotation_history) > 200:
            self.rotation_history = self.rotation_history[-200:]
        if old_conv_id and new_conv_id:
            self.record_resumed(
                old_conv_id,
                new_conv_id,
                target_email=to_email,
                from_email=from_email,
                now=completed,
            )
        else:
            week_ago = now - 7 * 86400
            self.resumed_conversations = {
                k: v
                for k, v in self.resumed_conversations.items()
                if float(v.get("at", 0.0)) >= week_ago
            }

    def prune_expired(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        self.ineligible_until = {k: v for k, v in self.ineligible_until.items() if v > now}
        cleaned: dict[str, dict[str, float]] = {}
        for em, pools in self.exhausted_until.items():
            alive = {p: ts for p, ts in pools.items() if ts > now}
            if alive:
                cleaned[em] = alive
        self.exhausted_until = cleaned

    def to_dict(self) -> dict[str, Any]:
        return {
            "exhausted_until": self.exhausted_until,
            "ineligible_until": self.ineligible_until,
            "rotation_history": self.rotation_history,
            "resumed_conversations": self.resumed_conversations,
            "last_rotation_ts": self.last_rotation_ts,
            "last_switch_completed_ts": self.last_switch_completed_ts,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RotatorState":
        return cls(
            exhausted_until=dict(data.get("exhausted_until") or {}),
            ineligible_until=dict(data.get("ineligible_until") or {}),
            rotation_history=list(data.get("rotation_history") or []),
            resumed_conversations=dict(data.get("resumed_conversations") or {}),
            last_rotation_ts=float(data.get("last_rotation_ts") or 0.0),
            last_switch_completed_ts=float(data.get("last_switch_completed_ts") or 0.0),
        )


def load_state(cfg: RotatorConfig) -> RotatorState:
    path = cfg.state_path
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return RotatorState.from_dict(data)
        except (OSError, json.JSONDecodeError):
            pass
    return RotatorState()


def save_state(cfg: RotatorConfig, state: RotatorState, *, now: float | None = None) -> None:
    state.prune_expired(now=now)
    atomic_write_json(cfg.state_path, state.to_dict())


def append_event(cfg: RotatorConfig, event: dict[str, Any]) -> None:
    cfg.events_path.parent.mkdir(parents=True, exist_ok=True)
    record = {"ts": time.time(), **event}
    with open(cfg.events_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        fh.flush()


def load_hook_heartbeat(cfg: RotatorConfig) -> dict[str, Any] | None:
    path = cfg.hook_heartbeat_path
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def record_hook_heartbeat(
    cfg: RotatorConfig,
    *,
    event_name: str,
    term_reason: str,
    kind: str,
    should_rotate: bool,
    now: float | None = None,
) -> None:
    """Record a metadata-only heartbeat proving Antigravity invoked the hook.

    Intentionally excludes prompts, error bodies, workspace paths, and secrets.
    """
    prev = load_hook_heartbeat(cfg) or {}
    invocations = int(prev.get("invocations") or 0) + 1
    payload = {
        "last_invoked_at": time.time() if now is None else now,
        "last_event": event_name[:32],
        "last_term_reason": term_reason[:48],
        "last_kind": kind[:48],
        "last_should_rotate": bool(should_rotate),
        "invocations": invocations,
    }
    atomic_write_json(cfg.hook_heartbeat_path, payload)


def enqueue_event(cfg: RotatorConfig, job: dict[str, Any]) -> Path:
    cfg.queue_dir.mkdir(parents=True, exist_ok=True)
    name = f"{int(time.time() * 1000)}-{os.getpid()}-{random.randint(10000, 99999)}.json"
    path = cfg.queue_dir / name
    atomic_write_json(path, job)
    return path


def read_queued_events(cfg: RotatorConfig) -> list[tuple[Path, dict[str, Any]]]:
    if not cfg.queue_dir.is_dir():
        return []
    out: list[tuple[Path, dict[str, Any]]] = []
    for p in sorted(cfg.queue_dir.glob("*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                out.append((p, data))
            else:
                p.unlink(missing_ok=True)
        except (OSError, json.JSONDecodeError):
            continue
    return out


@contextmanager
def single_instance_lock(lock_path: Path) -> Iterator[bool]:
    """Acquire a non-blocking OS-level file lock (auto-released on crash/exit)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+b")
    locked = False
    try:
        fh.seek(0)
        if os.name == "nt":
            import msvcrt

            try:
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                locked = True
            except OSError:
                locked = False
        else:
            import fcntl

            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except OSError:
                locked = False
        yield locked
    finally:
        if locked:
            try:
                fh.seek(0)
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()
