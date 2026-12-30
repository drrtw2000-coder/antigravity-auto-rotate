"""Hub discovery, transcript context reader, and documented ConversationService resume."""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .classifier import redact_secrets
from .config import RotatorConfig
from .state import atomic_write_text

RpcCallFn = Callable[[str, dict[str, str], dict[str, Any]], tuple[int, dict[str, Any]]]


@dataclass(frozen=True)
class HubInfo:
    pid: int
    http_port: int
    csrf_token: str
    ls_version: str
    path: Path


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return code.value == STILL_ACTIVE
            return False
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def find_live_hub(
    daemon_dir: Path,
    *,
    exclude_pid: int | None = None,
    pid_alive_fn: Callable[[int], bool] = is_pid_alive,
) -> HubInfo | None:
    if not daemon_dir.is_dir():
        return None
    hubs = sorted(daemon_dir.glob("hub_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    for path in hubs:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        pid = int(data.get("pid") or 0)
        port = int(data.get("httpPort") or 0)
        csrf = str(data.get("csrfToken") or "")
        ver = str(data.get("lsVersion") or "")
        if not pid or not port or not csrf:
            continue
        if exclude_pid is not None and pid == exclude_pid:
            continue
        if pid_alive_fn(pid):
            return HubInfo(pid=pid, http_port=port, csrf_token=csrf, ls_version=ver, path=path)
    return None


def default_rpc_call(url: str, headers: dict[str, str], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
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


def _hub_call(hub: HubInfo, method: str, payload: dict[str, Any], rpc_call: RpcCallFn = default_rpc_call) -> tuple[int, dict[str, Any]]:
    url = f"http://127.0.0.1:{hub.http_port}/product.v1.ConversationService/{method}"
    headers = {
        "Content-Type": "application/json",
        "Connect-Protocol-Version": "1",
        "x-antigravity-csrf-token": hub.csrf_token,
    }
    return rpc_call(url, headers, payload)


def wait_for_new_hub(
    cfg: RotatorConfig,
    *,
    exclude_pid: int | None,
    rpc_call: RpcCallFn = default_rpc_call,
    pid_alive_fn: Callable[[int], bool] = is_pid_alive,
) -> HubInfo | None:
    deadline = time.time() + cfg.hub_ready_timeout_seconds
    daemon_dir = Path(cfg.daemon_dir)
    while time.time() < deadline:
        hub = find_live_hub(daemon_dir, exclude_pid=exclude_pid, pid_alive_fn=pid_alive_fn)
        if hub is not None:
            st, _ = _hub_call(hub, "ListConversations", {"pageSize": 1}, rpc_call=rpc_call)
            if st == 200:
                return hub
        time.sleep(1.0)
    return None


def read_transcript_tail(transcript_path: str | None, max_lines: int = 8, max_chars: int = 1200) -> str:
    if not transcript_path:
        return ""
    p = Path(transcript_path)
    if not p.is_file():
        return ""
    try:
        # Read last ~32 KB only to stay fast on large transcripts
        size = p.stat().st_size
        with open(p, "rb") as fh:
            if size > 32768:
                fh.seek(size - 32768)
            raw = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return ""
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    tail = lines[-max_lines:]
    snippets: list[str] = []
    for ln in tail:
        if ln.startswith("{"):
            try:
                obj = json.loads(ln)
                role = obj.get("role") or obj.get("type") or obj.get("event") or "entry"
                content = obj.get("content") or obj.get("text") or obj.get("message") or ""
                if isinstance(content, (dict, list)):
                    content = json.dumps(content, ensure_ascii=False)
                text = redact_secrets(str(content)).replace("\n", " ").strip()[:220]
                if text:
                    snippets.append(f"- [{role}] {text}")
                continue
            except json.JSONDecodeError:
                pass
        snippets.append(f"- {redact_secrets(ln)[:220]}")
    joined = "\n".join(snippets)
    return joined[-max_chars:]


_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._\-]+")


def _safe_filename_id(conv_id: str) -> str:
    cleaned = _SAFE_ID_RE.sub("_", conv_id.strip()).strip("._")
    return cleaned[:80] or "unknown"


def list_running_conversations(
    hub: HubInfo | None,
    *,
    cfg: RotatorConfig,
    exclude_ids: set[str] | None = None,
    max_pages: int = 5,
    rpc_call: RpcCallFn = default_rpc_call,
) -> list[dict[str, Any]]:
    """Snapshot top-level RUN_STATE_RUNNING conversations before Desktop restarts."""
    if hub is None:
        return []
    excluded = {cid for cid in (exclude_ids or set()) if cid}
    seen: set[str] = set()
    running: list[dict[str, Any]] = []
    page_token = ""

    for _ in range(max_pages):
        body: dict[str, Any] = {"pageSize": 100, "includeArchived": False}
        if page_token:
            body["pageToken"] = page_token
        st, resp = _hub_call(hub, "ListConversations", body, rpc_call=rpc_call)
        if st != 200 or not isinstance(resp, dict):
            break
        for conv in resp.get("conversations") or []:
            if not isinstance(conv, dict):
                continue
            state = conv.get("state") or {}
            if str(state.get("runState") or "") != "RUN_STATE_RUNNING":
                continue
            meta = conv.get("metadata") or {}
            if str(meta.get("parentConversationId") or "").strip():
                continue
            cid = str(meta.get("rootConversationId") or conv.get("id") or "").strip()
            if not cid or cid in excluded or cid in seen:
                continue
            seen.add(cid)
            ann = conv.get("annotations") or {}
            tp = Path(cfg.brain_dir) / cid / ".system_generated" / "logs" / "transcript.jsonl"
            running.append(
                {
                    "detected_at": time.time(),
                    "kind": "interrupted_by_rotation",
                    "pool": "",
                    "reason": "conversation was RUN_STATE_RUNNING when Desktop restarted for account rotation",
                    "errorSummary": "",
                    "conversationId": cid,
                    "rootConversationId": cid,
                    "projectId": str(meta.get("projectId") or "").strip(),
                    "workspacePaths": [],
                    "transcriptPath": str(tp) if tp.is_file() else "",
                    "modelName": "",
                    "lastUserInput": "",
                    "oldTitle": str(ann.get("title") or state.get("summary") or "").strip(),
                    "fullyIdle": False,
                }
            )
        next_tok = str(resp.get("nextPageToken") or "").strip()
        if not next_tok:
            break
        page_token = next_tok
    return running


def build_handoff_prompt(
    event: dict[str, Any],
    *,
    old_email: str | None,
    new_email: str,
    old_title: str = "",
) -> str:
    old_cid = str(event.get("rootConversationId") or event.get("conversationId") or "unknown")
    kind = str(event.get("kind") or "quota_exhausted")
    workspaces = event.get("workspacePaths") or []
    ws_str = ", ".join(str(w) for w in workspaces) if workspaces else "(none)"
    last_input = redact_secrets(str(event.get("lastUserInput") or "")).strip()[:1200]
    err = redact_secrets(str(event.get("errorSummary") or event.get("error") or "")).strip()[:240]
    transcript = str(event.get("transcriptPath") or "")
    tail = read_transcript_tail(transcript)

    if kind == "interrupted_by_rotation":
        intro = (
            f"Auto-resumed because this conversation was still running when account `{old_email or 'previous'}` "
            f"hit a rotation trigger and Antigravity restarted on `{new_email}`."
        )
    else:
        intro = (
            f"Auto-resumed after account `{old_email or 'previous'}` stopped with `{kind}` "
            f"and Antigravity rotated to `{new_email}`."
        )

    parts = [
        intro,
        "",
        f"- Previous conversation ID: `{old_cid}`",
    ]
    if old_title:
        parts.append(f"- Previous title/summary: {redact_secrets(old_title)[:160]}")
    parts.append(f"- Workspace(s): {ws_str}")
    if err:
        parts.append(f"- Stop error: {err}")
    if transcript:
        parts.append(f"- Prior transcript path: `{transcript}`")
    if last_input:
        parts.extend(["", "Original user request:", last_input])
    if tail:
        parts.extend(["", "Recent transcript tail (redacted):", tail])
    parts.extend(
        [
            "",
            "Please inspect the prior conversation transcript (if needed) and current workspace state so you do not repeat completed steps, then continue and finish the interrupted task.",
        ]
    )
    return "\n".join(parts)


_RESUMED_PREFIX_RE = re.compile(
    r"^(?:\s*(?:\[resumed(?:\s+#?\d+)?\]|↺\s*[^·]{1,40}\s*·)\s*)+",
    re.IGNORECASE,
)


def strip_resumed_prefixes(title: str, *, project_name: str = "") -> str:
    """Remove stacked `[Resumed]` or `↺ <project> · ` tags and normalize whitespace."""
    collapsed = " ".join((title or "").splitlines()).strip()
    cleaned = _RESUMED_PREFIX_RE.sub("", collapsed).strip()
    if project_name:
        proj = " ".join(project_name.split()).strip()
        if proj:
            prefix_re = re.compile(rf"^(?:\s*{re.escape(proj[:28].strip())}\s*·\s*)+", re.IGNORECASE)
            cleaned = prefix_re.sub("", cleaned).strip()
    return cleaned


def resolve_project_name(
    hub: HubInfo | None,
    project_id: str | None,
    *,
    workspace_paths: list[str] | None = None,
    rpc_call: RpcCallFn = default_rpc_call,
) -> str:
    """Resolve human-readable project folder name via LanguageServerService/ReadProject."""
    if hub is not None and project_id:
        url = f"http://127.0.0.1:{hub.http_port}/exa.language_server_pb.LanguageServerService/ReadProject"
        headers = {
            "Content-Type": "application/json",
            "x-codeium-csrf-token": hub.csrf_token,
        }
        st, resp = rpc_call(url, headers, {"id": project_id})
        if st == 200 and isinstance(resp, dict):
            name = str((resp.get("project") or {}).get("name") or "").strip()
            if name:
                return name
    for ws in workspace_paths or []:
        base = Path(str(ws)).name.strip()
        if base:
            return base
    return ""


def format_resumed_title(
    raw_title: str,
    *,
    project_name: str = "",
    fallback: str = "session",
    max_base_chars: int = 48,
) -> str:
    """Return an idempotent compact sidebar title with project name up front."""
    proj = " ".join(redact_secrets(project_name or "").splitlines()).strip()[:28].strip()
    base = strip_resumed_prefixes(redact_secrets(raw_title or ""), project_name=proj)
    if not base:
        base = strip_resumed_prefixes(redact_secrets(fallback or "session"), project_name=proj) or "session"
    if proj:
        return f"↺ {proj} · {base[:max_base_chars].strip()}"
    return f"[Resumed] {base[:60].strip()}"


def resume_conversation(
    cfg: RotatorConfig,
    hub: HubInfo | None,
    event: dict[str, Any],
    *,
    old_email: str | None,
    new_email: str,
    write_last_handoff: bool = True,
    rpc_call: RpcCallFn = default_rpc_call,
) -> tuple[str | None, str]:
    """Create a resumed conversation via documented ConversationService.

    Returns (new_conversation_id_or_None, status_message). Always writes
    `handoffs/<conv>.md` (when conversation ID is known) and updates
    `last-handoff.md` when `write_last_handoff` is True.
    """
    old_cid = str(event.get("rootConversationId") or event.get("conversationId") or "")
    project_id = str(event.get("projectId") or "").strip() or None
    model_name = str(event.get("modelName") or "").strip() or None
    old_title = str(event.get("oldTitle") or "").strip()

    if hub is not None and old_cid:
        st, conv = _hub_call(hub, "GetConversation", {"conversationId": old_cid}, rpc_call=rpc_call)
        if st == 200:
            meta = conv.get("metadata") or {}
            ann = conv.get("annotations") or {}
            state = conv.get("state") or {}
            project_id = project_id or (str(meta.get("projectId") or "").strip() or None)
            old_title = str(ann.get("title") or state.get("summary") or old_title).strip()

    project_name = resolve_project_name(
        hub,
        project_id,
        workspace_paths=list(event.get("workspacePaths") or []),
        rpc_call=rpc_call,
    )
    clean_old_title = strip_resumed_prefixes(old_title, project_name=project_name)
    prompt_text = build_handoff_prompt(
        event,
        old_email=old_email,
        new_email=new_email,
        old_title=clean_old_title,
    )
    if old_cid:
        atomic_write_text(cfg.handoffs_dir / f"{_safe_filename_id(old_cid)}.md", prompt_text + "\n")
    if write_last_handoff:
        atomic_write_text(cfg.last_handoff_path, prompt_text + "\n")

    if not cfg.resume_enabled or cfg.resume_mode != "create-handoff":
        return None, "handoff written (resume_mode=notify-only)"
    if hub is None:
        return None, "handoff written (new hub not reachable)"

    title = format_resumed_title(
        old_title or str(event.get("lastUserInput") or ""),
        project_name=project_name,
        fallback=old_cid or "session",
    )
    payload: dict[str, Any] = {
        "title": title,
        "tags": ["auto-rotated"],
        "prompt": [{"text": prompt_text}],
    }
    if project_id:
        payload["projectId"] = project_id
    if model_name:
        payload["model"] = model_name

    st, resp = _hub_call(hub, "CreateConversation", payload, rpc_call=rpc_call)
    # Fallback once if server rejects the raw model ID string
    if st in (400, 404) and "model" in payload:
        payload.pop("model", None)
        st, resp = _hub_call(hub, "CreateConversation", payload, rpc_call=rpc_call)

    if st == 200:
        new_id = str((resp.get("conversation") or {}).get("id") or "")
        if new_id:
            return new_id, f"created resumed conversation {new_id}"
        return None, "CreateConversation returned 200 without conversation.id"
    return None, f"CreateConversation HTTP {st}: {str((resp.get('error') or {}).get('message') or '')[:120]}"
