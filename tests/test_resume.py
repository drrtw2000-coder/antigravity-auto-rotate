import json
from pathlib import Path

from antigravity_rotator.config import RotatorConfig
from antigravity_rotator.resume import (
    HubInfo,
    build_handoff_prompt,
    find_live_hub,
    format_resumed_title,
    list_running_conversations,
    resume_conversation,
)


def test_find_live_hub_excludes_old_pid_and_dead_pid(tmp_path: Path):
    (tmp_path / "hub_1001.json").write_text(
        json.dumps({"pid": 111, "httpPort": 1001, "csrfToken": "c1", "lsVersion": "2.43.1"}),
        encoding="utf-8",
    )
    (tmp_path / "hub_1002.json").write_text(
        json.dumps({"pid": 222, "httpPort": 1002, "csrfToken": "c2", "lsVersion": "2.43.1"}),
        encoding="utf-8",
    )
    hub = find_live_hub(tmp_path, exclude_pid=111, pid_alive_fn=lambda pid: pid == 222)
    assert hub is not None
    assert hub.pid == 222
    assert hub.http_port == 1002

    assert find_live_hub(tmp_path, exclude_pid=222, pid_alive_fn=lambda pid: pid == 222) is None


def test_build_handoff_prompt_redacts_transcript_secrets(tmp_path: Path):
    tp = tmp_path / "transcript.jsonl"
    tp.write_text(
        json.dumps({"role": "user", "content": "test Bearer ya29.SECRET_VALUE"}) + "\n",
        encoding="utf-8",
    )
    prompt = build_handoff_prompt(
        {
            "conversationId": "conv-1",
            "workspacePaths": ["C:/work/demo"],
            "transcriptPath": str(tp),
            "lastUserInput": "Finish deploy",
            "errorSummary": "RESOURCE_EXHAUSTED (code 429): Individual quota reached",
        },
        old_email="a@gmail.com",
        new_email="b@gmail.com",
        old_title="Deploy demo",
    )
    assert "ya29.SECRET_VALUE" not in prompt
    assert "[REDACTED]" in prompt
    assert "Finish deploy" in prompt
    assert "conv-1" in prompt


def test_resume_conversation_creates_handoff_with_model_fallback(tmp_path: Path):
    cfg = RotatorConfig(state_dir=str(tmp_path / "state"))
    hub = HubInfo(pid=222, http_port=1002, csrf_token="tok", ls_version="2.43.1", path=tmp_path / "h.json")
    calls = []

    def fake_rpc(url, headers, body):
        calls.append((url.rsplit("/", 1)[-1], dict(body)))
        if url.endswith("/GetConversation"):
            return 200, {"metadata": {"projectId": "proj-9"}, "state": {"summary": "My Task"}}
        if url.endswith("/CreateConversation"):
            if "model" in body:
                return 400, {"error": {"message": "unknown model"}}
            return 200, {"conversation": {"id": "new-conv-99"}}
        return 404, {}

    new_id, msg = resume_conversation(
        cfg,
        hub,
        {"conversationId": "old-9", "modelName": "weird-model-id", "lastUserInput": "Do X"},
        old_email="a@gmail.com",
        new_email="b@gmail.com",
        rpc_call=fake_rpc,
    )
    assert new_id == "new-conv-99"
    assert "new-conv-99" in msg
    assert cfg.last_handoff_path.is_file()
    # Verified ReadProject lookup + fallback stripped invalid model and preserved projectId
    assert calls[0][0] == "GetConversation"
    assert calls[1][0] == "ReadProject" and calls[1][1]["id"] == "proj-9"
    assert calls[2][0] == "CreateConversation" and calls[2][1]["model"] == "weird-model-id"
    assert calls[3][0] == "CreateConversation" and "model" not in calls[3][1]
    assert calls[3][1]["projectId"] == "proj-9"
    assert (cfg.handoffs_dir / "old-9.md").is_file()


def test_list_running_conversations_filters_and_paginates(tmp_path: Path):
    brain = tmp_path / "brain"
    tp = brain / "run-1" / ".system_generated" / "logs" / "transcript.jsonl"
    tp.parent.mkdir(parents=True)
    tp.write_text('{"role":"user","content":"keep going"}\n', encoding="utf-8")

    cfg = RotatorConfig(state_dir=str(tmp_path / "state"), brain_dir=str(brain))
    hub = HubInfo(pid=111, http_port=1001, csrf_token="tok", ls_version="2.43.1", path=tmp_path / "h.json")

    def fake_rpc(url, headers, body):
        assert url.endswith("/ListConversations")
        if not body.get("pageToken"):
            return 200, {
                "conversations": [
                    {"id": "run-1", "metadata": {"projectId": "p1", "rootConversationId": "run-1"}, "annotations": {"title": "Active 1"}, "state": {"runState": "RUN_STATE_RUNNING"}},
                    {"id": "idle-1", "metadata": {"projectId": "p1"}, "state": {"runState": "RUN_STATE_IDLE"}},
                    {"id": "child-1", "metadata": {"parentConversationId": "run-1", "rootConversationId": "run-1"}, "state": {"runState": "RUN_STATE_RUNNING"}},
                    {"id": "excl-1", "metadata": {"rootConversationId": "excl-1"}, "state": {"runState": "RUN_STATE_RUNNING"}},
                ],
                "nextPageToken": "page2",
            }
        return 200, {
            "conversations": [
                {"id": "run-2", "metadata": {"projectId": "p2", "rootConversationId": "run-2"}, "state": {"summary": "Active 2", "runState": "RUN_STATE_RUNNING"}},
            ],
            "nextPageToken": "",
        }

    found = list_running_conversations(hub, cfg=cfg, exclude_ids={"excl-1"}, rpc_call=fake_rpc)
    assert [ev["rootConversationId"] for ev in found] == ["run-1", "run-2"]
    assert found[0]["transcriptPath"] == str(tp)
    assert found[0]["oldTitle"] == "Active 1"
    assert found[1]["transcriptPath"] == ""
    assert found[1]["oldTitle"] == "Active 2"


def test_resume_interrupted_by_rotation_writes_per_conv_handoff_only(tmp_path: Path):
    cfg = RotatorConfig(state_dir=str(tmp_path / "state"))
    hub = HubInfo(pid=222, http_port=1002, csrf_token="tok", ls_version="2.43.1", path=tmp_path / "h.json")

    def fake_rpc(url, headers, body):
        if url.endswith("/GetConversation"):
            return 404, {}
        return 200, {"conversation": {"id": "new-run-2"}}

    new_id, _msg = resume_conversation(
        cfg,
        hub,
        {"conversationId": "run-2", "rootConversationId": "run-2", "kind": "interrupted_by_rotation", "projectId": "p2", "oldTitle": "Build Job"},
        old_email="a@gmail.com",
        new_email="b@gmail.com",
        write_last_handoff=False,
        rpc_call=fake_rpc,
    )
    assert new_id == "new-run-2"
    assert not cfg.last_handoff_path.exists()
    hf = (cfg.handoffs_dir / "run-2.md").read_text(encoding="utf-8")
    assert "still running" in hf
    assert "Build Job" in hf


def test_format_resumed_title_deduplicates_stacked_prefixes(tmp_path: Path):
    assert (
        format_resumed_title("[Resumed] [Resumed] [Resumed] Product Revenue Potential Evaluation")
        == "[Resumed] Product Revenue Potential Evaluation"
    )
    assert format_resumed_title("  [resumed #2] [Resumed] Task\nName  ") == "[Resumed] Task Name"
    assert format_resumed_title("[Resumed] [Resumed]", fallback="abc-123") == "[Resumed] abc-123"
    assert (
        format_resumed_title(
            "↺ antigravity-doctor · ↺ antigravity-doctor · [Resumed] Quota Fix",
            project_name="antigravity-doctor",
        )
        == "↺ antigravity-doctor · Quota Fix"
    )

    cfg = RotatorConfig(state_dir=str(tmp_path / "state"))
    hub = HubInfo(pid=222, http_port=1002, csrf_token="tok", ls_version="2.43.1", path=tmp_path / "h.json")
    seen_titles = []

    def fake_rpc(url, headers, body):
        if url.endswith("/GetConversation"):
            return 200, {"metadata": {"projectId": "p1"}, "annotations": {"title": "[Resumed] [Resumed] My Session"}}
        if url.endswith("/ReadProject"):
            return 200, {"project": {"id": "p1", "name": "antigravity-doctor"}}
        seen_titles.append(body["title"])
        return 200, {"conversation": {"id": "new-1"}}

    new_id, _ = resume_conversation(
        cfg,
        hub,
        {"conversationId": "old-1", "rootConversationId": "old-1"},
        old_email="a@gmail.com",
        new_email="b@gmail.com",
        rpc_call=fake_rpc,
    )
    assert new_id == "new-1"
    assert seen_titles == ["↺ antigravity-doctor · My Session"]
    assert "[Resumed] [Resumed]" not in (cfg.handoffs_dir / "old-1.md").read_text(encoding="utf-8")
