import io
import json
import sys
from pathlib import Path

from antigravity_rotator.config import RotatorConfig
from antigravity_rotator.hook import handle_stop_payload, run_hook_stdin
from antigravity_rotator.state import load_hook_heartbeat, load_state, read_queued_events, save_state, single_instance_lock


def test_hook_enqueues_on_quota_exhausted_and_skips_capacity(tmp_path: Path):
    cfg = RotatorConfig(state_dir=str(tmp_path / "state"))
    cap = {
        "terminationReason": "ERROR",
        "error": 'RESOURCE_EXHAUSTED (code 429): "reason":"MODEL_CAPACITY_EXHAUSTED"',
        "conversationId": "c1",
    }
    assert handle_stop_payload(cap, cfg=cfg) is None
    assert read_queued_events(cfg) == []

    quota = {
        "terminationReason": "ERROR",
        "fullyIdle": False,
        "conversationId": "child-1",
        "rootConversationId": "root-1",
        "modelName": "gemini-4-helium",
        "lastUserInput": "Finish the refactor",
        "error": "transport error (ResourceExhausted, HTTP 429): Individual quota reached. Resets in 2h0m0s.",
    }
    job = handle_stop_payload(quota, cfg=cfg, project_id_env="proj-123")
    assert job is not None
    queued = read_queued_events(cfg)
    assert len(queued) == 1
    assert queued[0][1]["rootConversationId"] == "root-1"
    assert queued[0][1]["projectId"] == "proj-123"
    assert queued[0][1]["reset_in_seconds"] == 7200


def test_run_hook_stdin_always_fails_open(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", type("S", (), {"buffer": io.BytesIO(b"{not valid json")})())
    rc = run_hook_stdin()
    out = capsys.readouterr().out.strip()
    assert rc == 0
    assert json.loads(out) == {"decision": ""}


def test_state_persistence_and_single_instance_lock(tmp_path: Path):
    cfg = RotatorConfig(state_dir=str(tmp_path / "state"))
    st = load_state(cfg)
    st.mark_exhausted("A@gmail.com", "gemini", 9999999999.0)
    st.record_rotation(
        from_email="a@gmail.com",
        to_email="b@gmail.com",
        kind="quota_exhausted",
        pool="gemini",
        old_conv_id="old-1",
        new_conv_id="new-1",
    )
    save_state(cfg, st)

    st2 = load_state(cfg)
    assert st2.is_exhausted("a@gmail.com", "gemini")
    assert st2.resumed_conversations["old-1"]["new_conversation_id"] == "new-1"

    with single_instance_lock(cfg.lock_path) as got1:
        assert got1 is True
        with single_instance_lock(cfg.lock_path) as got2:
            assert got2 is False
    with single_instance_lock(cfg.lock_path) as got3:
        assert got3 is True


def test_hook_records_metadata_only_heartbeat(tmp_path: Path):
    cfg = RotatorConfig(state_dir=str(tmp_path / "state"))
    normal = {
        "hookEventName": "Stop",
        "terminationReason": "NO_TOOL_CALL",
        "lastUserInput": "SUPER SECRET PROMPT TEXT",
        "error": "",
    }
    assert handle_stop_payload(normal, cfg=cfg) is None
    hb1 = load_hook_heartbeat(cfg)
    assert hb1 is not None
    assert hb1["last_event"] == "Stop"
    assert hb1["last_term_reason"] == "NO_TOOL_CALL"
    assert hb1["last_kind"] == "none"
    assert hb1["last_should_rotate"] is False
    assert hb1["invocations"] == 1
    assert "SUPER SECRET" not in cfg.hook_heartbeat_path.read_text(encoding="utf-8")

    quota = {
        "hookEventName": "Stop",
        "terminationReason": "ERROR",
        "conversationId": "c9",
        "lastUserInput": "ANOTHER SECRET",
        "error": "ResourceExhausted HTTP 429 Individual quota reached ya29.TOKEN",
    }
    assert handle_stop_payload(quota, cfg=cfg) is not None
    hb2 = load_hook_heartbeat(cfg)
    assert hb2 is not None
    assert hb2["invocations"] == 2
    assert hb2["last_kind"] == "quota_exhausted"
    assert hb2["last_should_rotate"] is True
    raw = cfg.hook_heartbeat_path.read_text(encoding="utf-8")
    assert "ANOTHER SECRET" not in raw
    assert "ya29.TOKEN" not in raw


def test_state_persists_last_switch_completed_ts_with_legacy_default(tmp_path: Path):
    cfg = RotatorConfig(state_dir=str(tmp_path / "state"))
    cfg.state_path.parent.mkdir(parents=True, exist_ok=True)
    cfg.state_path.write_text(json.dumps({"last_rotation_ts": 500.0}), encoding="utf-8")
    legacy = load_state(cfg)
    assert legacy.last_rotation_ts == 500.0
    assert legacy.last_switch_completed_ts == 0.0

    legacy.record_rotation(
        from_email="a@gmail.com",
        to_email="b@gmail.com",
        kind="quota_exhausted",
        pool="gemini",
        old_conv_id="o1",
        new_conv_id="n1",
        now=600.0,
        switch_completed_ts=612.5,
    )
    save_state(cfg, legacy, now=612.5)
    reloaded = load_state(cfg)
    assert reloaded.last_switch_completed_ts == 612.5


def test_state_was_resumed_allows_re_resume_on_different_account(tmp_path: Path):
    cfg = RotatorConfig(state_dir=str(tmp_path / "state"))
    st = load_state(cfg)
    st.record_resumed("conv-x", "conv-x2", from_email="a@gmail.com", target_email="b@gmail.com", now=1000.0)
    # Same switch / same target within TTL -> dedup
    assert st.was_resumed("conv-x", from_email="a@gmail.com", target_email="b@gmail.com", now=1050.0) is True
    assert st.was_resumed("conv-x", target_email="b@gmail.com", now=1050.0) is True
    # Later continued on account B and rotated to C -> MUST allow resume!
    assert st.was_resumed("conv-x", from_email="b@gmail.com", target_email="c@gmail.com", now=1100.0) is False
    # Same account A again after 1h -> MUST allow resume!
    assert st.was_resumed("conv-x", from_email="a@gmail.com", target_email="c@gmail.com", now=5000.0) is False
    # Legacy entry with no from_email -> dedup within 10m, allow afterwards
    st.resumed_conversations["legacy-1"] = {"new_conversation_id": "leg-2", "at": 1000.0, "target_email": "b@gmail.com"}
    assert st.was_resumed("legacy-1", from_email="c@gmail.com", target_email="d@gmail.com", now=1200.0) is True
    assert st.was_resumed("legacy-1", from_email="c@gmail.com", target_email="d@gmail.com", now=1700.0) is False
