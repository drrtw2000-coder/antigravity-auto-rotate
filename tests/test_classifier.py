from antigravity_rotator.classifier import (
    classify_stop_event,
    detect_pool,
    parse_reset_duration_seconds,
    redact_secrets,
)
from antigravity_rotator.config import RotatorConfig


def test_real_individual_quota_error_rotates_even_when_not_fully_idle():
    # Verbatim pattern observed in Antigravity Stop hook on 2026-12-26 (10cf944e)
    payload = {
        "terminationReason": "ERROR",
        "fullyIdle": False,
        "modelName": "gemini-4-helium",
        "error": (
            "generating and executing: transport error (ResourceExhausted, HTTP 429): "
            "Individual quota reached. Please upgrade your subscription to increase your limits. "
            "Resets in 34h55m1s.: RESOURCE_EXHAUSTED (code 429): Individual quota reached."
        ),
    }
    res = classify_stop_event(payload)
    assert res.should_rotate is True
    assert res.kind == "quota_exhausted"
    assert res.pool == "gemini"
    assert res.reset_in_seconds == 34 * 3600 + 55 * 60 + 1


def test_model_capacity_exhausted_does_not_rotate():
    payload = {
        "terminationReason": "ERROR",
        "fullyIdle": True,
        "modelName": "gemini-4-hydrogen-tiered-high",
        "error": (
            'RESOURCE_EXHAUSTED (code 429): {"@type":"type.googleapis.com/google.rpc.ErrorInfo", '
            '"reason":"MODEL_CAPACITY_EXHAUSTED", "metadata":{"error_number":"2010"}}'
        ),
    }
    res = classify_stop_event(payload)
    assert res.should_rotate is False
    assert res.kind == "capacity_transient"


def test_claude_model_routes_to_3p_pool():
    assert detect_pool("claude-opus-5-5-high") == "3p"
    assert detect_pool("claude-sonnet-5-5") == "3p"
    assert detect_pool("gpt-5") == "3p"
    assert detect_pool("gemini-4-helium") == "gemini"
    assert detect_pool("") == "gemini"


def test_normal_stop_and_user_cancel_do_not_rotate():
    assert classify_stop_event({"terminationReason": "NO_TOOL_CALL", "error": ""}).should_rotate is False
    assert classify_stop_event({"terminationReason": "USER_CANCELED", "error": "canceled"}).should_rotate is False
    assert classify_stop_event({"terminationReason": "NO_TOOL_CALL", "error": "Individual quota reached"}).should_rotate is False


def test_ineligible_403_and_unauthorized_client_triggers():
    p403 = {
        "terminationReason": "ERROR",
        "error": "transport error (PermissionDenied, HTTP 403): You do not have a valid license of this product.",
    }
    assert classify_stop_event(p403).should_rotate is True
    assert classify_stop_event(p403).kind == "ineligible_403"
    assert classify_stop_event(p403, RotatorConfig(rotate_on_ineligible_403=False)).should_rotate is False

    pu = {
        "terminationReason": "ERROR",
        "error": 'oauth2: "unauthorized_client" "Unauthorized"',
    }
    assert classify_stop_event(pu).should_rotate is True
    assert classify_stop_event(pu).kind == "unauthorized_client"
    assert classify_stop_event(pu, RotatorConfig(rotate_on_unauthorized_client=False)).should_rotate is False


def test_parse_reset_duration_variants():
    assert parse_reset_duration_seconds("Resets in 167h45m16s.") == 167 * 3600 + 45 * 60 + 16
    assert parse_reset_duration_seconds("Resets in 1d2h3m4s") == 86400 + 7200 + 180 + 4
    assert parse_reset_duration_seconds("Resets in 45s") == 45
    assert parse_reset_duration_seconds("no reset here") is None


def test_redact_secrets_strips_tokens_and_urls():
    raw = (
        "Authorization: Bearer ya29.abc123_XYZ refresh_token=1//0eSecret "
        "secret=GOCSPX-abcdef123 https://accounts.google.com/v3/signin/continue?plt=TOPSECRET&scc=1"
    )
    red = redact_secrets(raw)
    assert "ya29.abc123_XYZ" not in red
    assert "1//0eSecret" not in red
    assert "GOCSPX-abcdef123" not in red
    assert "TOPSECRET" not in red
    assert "[REDACTED]" in red
