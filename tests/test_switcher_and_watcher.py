import json
import time
from pathlib import Path

from antigravity_rotator.config import RotatorConfig
from antigravity_rotator.eligibility import LOAD_CODE_ASSIST_URL, QUOTA_SUMMARY_URL
from antigravity_rotator.state import enqueue_event, load_state, save_state
from antigravity_rotator.switcher import parse_active_app_account
from antigravity_rotator.watcher import process_queued_events


def _write_acc(acc_dir: Path, acc_id: str, email: str, tags):
    acc_dir.mkdir(parents=True, exist_ok=True)
    (acc_dir / f"{acc_id}.json").write_text(
        json.dumps(
            {
                "id": acc_id,
                "email": email,
                "tags": tags,
                "disabled": False,
                "banned": False,
                "validation_blocked": False,
                "token": {
                    "access_token": f"tok-{acc_id}",
                    "expiry_timestamp": time.time() + 3600,
                    "project_id": "aicode-consumers",
                    "oauth_client_key": "antigravity_unified",
                },
            }
        ),
        encoding="utf-8",
    )


def test_parse_active_app_account_from_am_current_table():
    sample = """
│ Antigravity App (Classic) ┆ alice@example.com       ┆ Yes (v2.43.1) │
│ Antigravity IDE           ┆ bob@example.com         ┆ No            │
"""
    assert parse_active_app_account(sample) == "alice@example.com"


def test_watcher_coalesces_parent_and_child_switches_and_resumes_once(tmp_path: Path):
    acc_dir = tmp_path / "accounts"
    daemon_dir = tmp_path / "daemon"
    daemon_dir.mkdir(parents=True)
    (daemon_dir / "hub_1001.json").write_text(
        json.dumps({"pid": 111, "httpPort": 1001, "csrfToken": "c1", "lsVersion": "2.43.1"}),
        encoding="utf-8",
    )
    _write_acc(acc_dir, "1", "a@gmail.com", ["ready"])
    _write_acc(acc_dir, "2", "b@gmail.com", ["ready"])

    cfg = RotatorConfig(
        state_dir=str(tmp_path / "state"),
        accounts_dir=str(acc_dir),
        daemon_dir=str(daemon_dir),
        debounce_seconds=0.0,
        hub_ready_timeout_seconds=5,
        cooldown_seconds=60,
    )

    # Simulate simultaneous child + root quota Stop events (like 0a6eab52 + 10cf944e)
    enqueue_event(
        cfg,
        {"detected_at": 100.0, "kind": "quota_exhausted", "pool": "gemini", "conversationId": "child-1", "rootConversationId": "root-1", "reset_in_seconds": 3600},
    )
    enqueue_event(
        cfg,
        {"detected_at": 100.1, "kind": "quota_exhausted", "pool": "gemini", "conversationId": "root-1", "rootConversationId": "root-1", "lastUserInput": "Complete task", "reset_in_seconds": 3600},
    )

    switched = []
    rpc_calls = []
    toasts = []

    def fake_switch(_cfg, email):
        switched.append(email)
        (daemon_dir / "hub_2002.json").write_text(
            json.dumps({"pid": 222, "httpPort": 2002, "csrfToken": "c2", "lsVersion": "2.43.1"}),
            encoding="utf-8",
        )
        return True, "ok"

    def fake_post(url, headers, body):
        if url == LOAD_CODE_ASSIST_URL:
            return 200, {"currentTier": {"id": "free-tier"}, "cloudaicompanionProject": "aicode-consumers"}
        assert url == QUOTA_SUMMARY_URL
        return 200, {"groups": [{"displayName": "Gemini Models", "buckets": [{"bucketId": "gemini-weekly", "remainingFraction": 0.9}]}]}

    def fake_rpc(url, headers, body):
        method = url.rsplit("/", 1)[-1]
        rpc_calls.append(method)
        if method == "ListConversations":
            return 200, {"conversations": []}
        if method == "GetConversation":
            return 200, {"metadata": {"projectId": "p1"}, "state": {"summary": "Root Task"}}
        if method == "CreateConversation":
            return 200, {"conversation": {"id": "resumed-1"}}
        return 404, {}

    out = process_queued_events(
        cfg,
        wait_debounce=False,
        http_post=fake_post,
        refresh_fn=lambda *_: False,
        get_active_fn=lambda _: "a@gmail.com",
        switch_fn=fake_switch,
        rpc_call=fake_rpc,
        pid_alive_fn=lambda pid: pid in (111, 222),
        toast_fn=lambda _cfg, title, msg: toasts.append((title, msg)),
        now_fn=lambda: 1000.0,
    )
    assert out.action == "switched"
    assert switched == ["b@gmail.com"]
    assert len(toasts) == 2
    assert "picking next" in toasts[0][1]
    assert out.old_conv_id == "root-1"
    assert out.new_conv_id == "resumed-1"
    assert "CreateConversation" in rpc_calls

    st = load_state(cfg)
    assert st.is_exhausted("a@gmail.com", "gemini", now=1000.0)
    assert st.resumed_conversations["root-1"]["new_conversation_id"] == "resumed-1"


def test_watcher_respects_cooldown_circuit_breaker(tmp_path: Path):
    cfg = RotatorConfig(state_dir=str(tmp_path / "state"), cooldown_seconds=60)
    st = load_state(cfg)
    st.last_rotation_ts = 990.0
    st.last_switch_completed_ts = 995.0
    save_state(cfg, st)
    enqueue_event(cfg, {"detected_at": 1000.0, "kind": "quota_exhausted", "pool": "gemini", "conversationId": "c1"})
    rpc_calls = []
    out = process_queued_events(
        cfg,
        wait_debounce=False,
        get_active_fn=lambda _: "a@gmail.com",
        rpc_call=lambda url, *_: (rpc_calls.append(url), (200, {}))[1],
        now_fn=lambda: 1000.0,
    )
    assert out.action == "cooldown_blocked"
    assert rpc_calls == []
    assert (cfg.handoffs_dir / "c1.md").is_file()
    ev_line = json.loads(cfg.events_path.read_text(encoding="utf-8").splitlines()[-1])
    assert ev_line["handoffs_saved"] == ["c1"]


def test_watcher_resumes_multiple_queued_and_running_sessions_once(tmp_path: Path):
    acc_dir = tmp_path / "accounts"
    daemon_dir = tmp_path / "daemon"
    daemon_dir.mkdir(parents=True)
    (daemon_dir / "hub_1001.json").write_text(
        json.dumps({"pid": 111, "httpPort": 1001, "csrfToken": "c1", "lsVersion": "2.43.1"}),
        encoding="utf-8",
    )
    _write_acc(acc_dir, "1", "a@gmail.com", ["ready"])
    _write_acc(acc_dir, "2", "b@gmail.com", ["ready"])

    cfg = RotatorConfig(
        state_dir=str(tmp_path / "state"),
        accounts_dir=str(acc_dir),
        daemon_dir=str(daemon_dir),
        debounce_seconds=0.0,
        hub_ready_timeout_seconds=5,
        cooldown_seconds=60,
    )

    enqueue_event(cfg, {"detected_at": 100.0, "kind": "quota_exhausted", "pool": "gemini", "conversationId": "child-1", "rootConversationId": "root-1", "reset_in_seconds": 3600})
    enqueue_event(cfg, {"detected_at": 100.2, "kind": "quota_exhausted", "pool": "gemini", "conversationId": "root-1", "rootConversationId": "root-1", "lastUserInput": "Task 1", "reset_in_seconds": 3600})
    enqueue_event(cfg, {"detected_at": 100.1, "kind": "quota_exhausted", "pool": "gemini", "conversationId": "root-2", "rootConversationId": "root-2", "lastUserInput": "Task 2", "reset_in_seconds": 7200})

    switched = []
    created_titles = []
    seq = iter(["resumed-1", "resumed-2", "resumed-3"])

    def fake_switch(_cfg, email):
        switched.append(email)
        (daemon_dir / "hub_2002.json").write_text(
            json.dumps({"pid": 222, "httpPort": 2002, "csrfToken": "c2", "lsVersion": "2.43.1"}),
            encoding="utf-8",
        )
        return True, "ok"

    def fake_post(url, headers, body):
        if url == LOAD_CODE_ASSIST_URL:
            return 200, {"currentTier": {"id": "free-tier"}, "cloudaicompanionProject": "aicode-consumers"}
        return 200, {"groups": [{"displayName": "Gemini Models", "buckets": [{"bucketId": "gemini-weekly", "remainingFraction": 0.9}]}]}

    def fake_rpc(url, headers, body):
        method = url.rsplit("/", 1)[-1]
        if method == "ListConversations":
            if "1001" in url:
                return 200, {
                    "conversations": [
                        # root-1 is also RUNNING (e.g. fullyIdle=False) and must not be duplicated
                        {"id": "root-1", "metadata": {"projectId": "p1", "rootConversationId": "root-1"}, "state": {"runState": "RUN_STATE_RUNNING"}},
                        {"id": "running-3", "metadata": {"projectId": "p3", "rootConversationId": "running-3"}, "annotations": {"title": "Mid-turn job"}, "state": {"runState": "RUN_STATE_RUNNING"}},
                        {"id": "idle-4", "metadata": {"projectId": "p4", "rootConversationId": "idle-4"}, "state": {"runState": "RUN_STATE_IDLE"}},
                    ]
                }
            return 200, {"conversations": []}
        if method == "GetConversation":
            cid = body["conversationId"]
            return 200, {"metadata": {"projectId": f"p-{cid}"}, "state": {"summary": f"Summary {cid}"}}
        if method == "CreateConversation":
            created_titles.append(body["title"])
            return 200, {"conversation": {"id": next(seq)}}
        return 404, {}

    out = process_queued_events(
        cfg,
        wait_debounce=False,
        http_post=fake_post,
        refresh_fn=lambda *_: False,
        get_active_fn=lambda _: "a@gmail.com",
        switch_fn=fake_switch,
        rpc_call=fake_rpc,
        pid_alive_fn=lambda pid: pid in (111, 222),
        toast_fn=lambda *_: None,
        now_fn=lambda: 1000.0,
    )
    assert out.action == "switched"
    assert switched == ["b@gmail.com"]
    assert out.old_conv_id == "root-1"
    assert out.new_conv_id == "resumed-1"
    assert out.resumed_conv_ids == ["resumed-1", "resumed-2", "resumed-3"]
    assert len(created_titles) == 3
    assert (cfg.handoffs_dir / "root-1.md").is_file()
    assert (cfg.handoffs_dir / "root-2.md").is_file()
    assert (cfg.handoffs_dir / "running-3.md").is_file()

    st = load_state(cfg)
    assert st.resumed_conversations["root-1"]["new_conversation_id"] == "resumed-1"
    assert st.resumed_conversations["root-2"]["new_conversation_id"] == "resumed-2"
    assert st.resumed_conversations["running-3"]["new_conversation_id"] == "resumed-3"
    # Longest cooldown from batch (7200s) is preserved
    assert st.exhausted_until["a@gmail.com"]["gemini"] == 8200.0


def test_watcher_resumes_late_preswitch_event_during_cooldown_without_switching(tmp_path: Path):
    daemon_dir = tmp_path / "daemon"
    daemon_dir.mkdir(parents=True)
    (daemon_dir / "hub_2002.json").write_text(
        json.dumps({"pid": 222, "httpPort": 2002, "csrfToken": "c2", "lsVersion": "2.43.1"}),
        encoding="utf-8",
    )
    cfg = RotatorConfig(state_dir=str(tmp_path / "state"), daemon_dir=str(daemon_dir), cooldown_seconds=60)
    st = load_state(cfg)
    st.last_rotation_ts = 985.0
    st.last_switch_completed_ts = 995.0
    save_state(cfg, st)

    # Fired before switch finished (994.0 <= 995.0 + 2.0)
    enqueue_event(cfg, {"detected_at": 994.0, "kind": "quota_exhausted", "pool": "gemini", "conversationId": "late-b", "rootConversationId": "late-b"})

    switched = []

    def fake_rpc(url, headers, body):
        if url.endswith("/GetConversation"):
            return 200, {"metadata": {"projectId": "p2"}, "state": {"summary": "Late B"}}
        if url.endswith("/CreateConversation"):
            return 200, {"conversation": {"id": "resumed-late-b"}}
        return 404, {}

    out = process_queued_events(
        cfg,
        wait_debounce=False,
        get_active_fn=lambda _: "b@gmail.com",
        switch_fn=lambda *_: (switched.append(True), (True, "ok"))[1],
        rpc_call=fake_rpc,
        pid_alive_fn=lambda pid: pid == 222,
        now_fn=lambda: 1000.0,
    )
    assert out.action == "cooldown_blocked"
    assert switched == []
    assert out.resumed_conv_ids == ["resumed-late-b"]
    st2 = load_state(cfg)
    assert st2.resumed_conversations["late-b"]["new_conversation_id"] == "resumed-late-b"


def test_watcher_logs_live_snapshot_and_reresumes_on_new_account(tmp_path: Path):
    acc_dir = tmp_path / "accounts"
    daemon_dir = tmp_path / "daemon"
    daemon_dir.mkdir(parents=True)
    (daemon_dir / "hub_1001.json").write_text(
        json.dumps({"pid": 111, "httpPort": 1001, "csrfToken": "c1", "lsVersion": "2.43.1"}),
        encoding="utf-8",
    )
    _write_acc(acc_dir, "1", "a@gmail.com", ["ready"])
    _write_acc(acc_dir, "2", "b@gmail.com", ["ready"])
    _write_acc(acc_dir, "3", "c@gmail.com", ["ready"])

    cfg = RotatorConfig(
        state_dir=str(tmp_path / "state"),
        accounts_dir=str(acc_dir),
        daemon_dir=str(daemon_dir),
        debounce_seconds=0.0,
        hub_ready_timeout_seconds=5,
        cooldown_seconds=60,
    )
    st = load_state(cfg)
    # Previously resumed from a -> b 2h ago; now continuing thread on b and hitting quota -> MUST re-resume to c!
    st.record_resumed("shared-conv", "resumed-prev", from_email="a@gmail.com", target_email="b@gmail.com", now=1000.0)
    save_state(cfg, st, now=1000.0)

    enqueue_event(
        cfg,
        {"detected_at": 8200.0, "kind": "quota_exhausted", "pool": "gemini", "conversationId": "shared-conv", "rootConversationId": "shared-conv", "reset_in_seconds": 3600},
    )

    def fake_switch(_cfg, _email):
        (daemon_dir / "hub_2002.json").write_text(
            json.dumps({"pid": 222, "httpPort": 2002, "csrfToken": "c2", "lsVersion": "2.43.1"}),
            encoding="utf-8",
        )
        return True, "ok"

    def fake_post(url, headers, body):
        if url == LOAD_CODE_ASSIST_URL:
            return 200, {"currentTier": {"id": "free-tier"}, "cloudaicompanionProject": "aicode-consumers"}
        return 200, {"groups": [{"displayName": "Gemini Models", "buckets": [{"bucketId": "gemini-weekly", "remainingFraction": 0.9, "resetTime": "2027-01-05T00:00:00Z"}]}]}

    def fake_rpc(url, headers, body):
        if url.endswith("/ListConversations"):
            return 200, {"conversations": []}
        if url.endswith("/GetConversation"):
            return 200, {"metadata": {"projectId": "p1"}, "state": {"summary": "Shared"}}
        if url.endswith("/CreateConversation"):
            return 200, {"conversation": {"id": "resumed-on-c"}}
        return 404, {}

    out = process_queued_events(
        cfg,
        wait_debounce=False,
        http_post=fake_post,
        refresh_fn=lambda *_: False,
        get_active_fn=lambda _: "b@gmail.com",
        switch_fn=fake_switch,
        rpc_call=fake_rpc,
        pid_alive_fn=lambda pid: pid in (111, 222),
        toast_fn=lambda *_: None,
        now_fn=lambda: 8200.0,
    )
    assert out.action == "switched"
    assert out.new_conv_id == "resumed-on-c"
    snap_path = tmp_path / "state" / "quota-snapshots.jsonl"
    assert snap_path.is_file()
    snap = json.loads(snap_path.read_text(encoding="utf-8").splitlines()[-1])
    assert snap["source"] == "live"
    assert any(a["frac"] == 0.9 for a in snap["accounts"])
