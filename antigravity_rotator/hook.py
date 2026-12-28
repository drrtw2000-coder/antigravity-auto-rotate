"""Ultra-fast, fail-open Antigravity Stop hook handler."""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any

from .classifier import classify_stop_event
from .config import RotatorConfig, load_config
from .state import enqueue_event, record_hook_heartbeat


def handle_stop_payload(
    payload: dict[str, Any],
    *,
    cfg: "RotatorConfig | None" = None,
    project_id_env: str | None = None,
) -> dict[str, Any] | None:
    cfg = cfg or load_config()
    cls = classify_stop_event(payload, cfg)
    try:
        record_hook_heartbeat(
            cfg,
            event_name=str(payload.get("hookEventName") or "Stop"),
            term_reason=str(payload.get("terminationReason") or ""),
            kind=cls.kind,
            should_rotate=bool(cfg.enabled and cls.should_rotate),
        )
    except Exception:
        # Heartbeat is best-effort and must never interfere with hook execution
        pass
    if not cfg.enabled:
        return None
    if not cls.should_rotate:
        return None

    job = {
        "detected_at": time.time(),
        "kind": cls.kind,
        "pool": cls.pool,
        "reason": cls.reason,
        "reset_in_seconds": cls.reset_in_seconds,
        "errorSummary": cls.error_summary,
        "conversationId": str(payload.get("conversationId") or ""),
        "rootConversationId": str(payload.get("rootConversationId") or payload.get("conversationId") or ""),
        "projectId": str(project_id_env or os.environ.get("ANTIGRAVITY_PROJECT_ID") or ""),
        "workspacePaths": list(payload.get("workspacePaths") or []),
        "transcriptPath": str(payload.get("transcriptPath") or ""),
        "modelName": str(payload.get("modelName") or ""),
        "lastUserInput": str(payload.get("lastUserInput") or "")[:2000],
        "fullyIdle": bool(payload.get("fullyIdle")),
    }
    enqueue_event(cfg, job)
    return job


def run_hook_stdin() -> int:
    """Always emit {"decision": ""} and exit 0 so the agent loop never hangs."""
    try:
        raw = sys.stdin.buffer.read(65536)
        if raw:
            payload = json.loads(raw.decode("utf-8", errors="replace"))
            if isinstance(payload, dict):
                handle_stop_payload(payload)
    except Exception:
        # Fail-open by contract
        pass
    sys.stdout.write('{"decision": ""}\n')
    sys.stdout.flush()
    return 0
