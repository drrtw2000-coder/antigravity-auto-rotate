import json
import urllib.parse
from pathlib import Path

from antigravity_rotator.config import RotatorConfig
from antigravity_rotator.onboard import (
    UNIFIED_FULL_SCOPES,
    _write_local_helper_pages,
    _write_verify_helper_pages,
    build_manager_account_payload,
    build_unified_auth_url,
    classify_account_from_live_check,
    compute_pool_diff,
    extract_validation_url,
    find_edge_executable,
    is_safe_identifier_page,
    load_unified_oauth_credentials,
    select_onboard_candidates,
)


def test_load_unified_oauth_credentials_from_env_and_source(tmp_path: Path, monkeypatch):
    src = tmp_path / "mod.rs"
    src.write_text(
        'pub const GCP_CLIENT_ID: &str =\n    "884-test.apps.googleusercontent.com";\n'
        'pub const GCP_CLIENT_SECRET: &str = "dummy-test-sec";\n',
        encoding="utf-8",
    )
    cfg = RotatorConfig(am_auth_source=str(src))
    monkeypatch.delenv("AGY_OAUTH_CLIENT_ID", raising=False)
    monkeypatch.delenv("AGY_OAUTH_CLIENT_SECRET", raising=False)
    assert load_unified_oauth_credentials(cfg) == ("884-test.apps.googleusercontent.com", "dummy-test-sec")

    monkeypatch.setenv("AGY_OAUTH_CLIENT_ID", "env-id")
    monkeypatch.setenv("AGY_OAUTH_CLIENT_SECRET", "env-sec")
    assert load_unified_oauth_credentials(cfg) == ("env-id", "env-sec")


def test_compute_pool_diff_and_candidate_selection(tmp_path: Path):
    csv_path = tmp_path / "old.csv"
    csv_path.write_text(
        "email,name,disabled,created,last_used,credential_file,id\n"
        "ready@gmail.com,R,false,0,0,a.json,1\n"
        "verify@gmail.com,V,false,0,0,b.json,2\n"
        "reauth@gmail.com,X,false,0,0,c.json,3\n"
        "missing@gmail.com,M,false,0,0,d.json,4\n"
        "forgot@gmail.com,F,false,0,0,e.json,5\n",
        encoding="utf-8",
    )
    acc_dir = tmp_path / "accounts"
    acc_dir.mkdir()
    for aid, em, tag in (("1", "ready@gmail.com", "ready"), ("2", "verify@gmail.com", "verify"), ("3", "reauth@gmail.com", "reauth")):
        (acc_dir / f"{aid}.json").write_text(json.dumps({"id": aid, "email": em, "tags": [tag]}), encoding="utf-8")

    cfg = RotatorConfig(
        old_accounts_csv=str(csv_path),
        accounts_dir=str(acc_dir),
        forgotten_emails=["forgot@gmail.com"],
    )
    diff = compute_pool_diff(cfg)
    assert diff.ready == ["ready@gmail.com"]
    assert diff.verify == ["verify@gmail.com"]
    assert diff.reauth == ["reauth@gmail.com"]
    assert diff.missing == ["forgot@gmail.com", "missing@gmail.com"]
    assert select_onboard_candidates(diff, "missing", skip_forgotten=True, forgotten_emails=cfg.forgotten_emails) == ["missing@gmail.com"]
    assert select_onboard_candidates(diff, "all", skip_forgotten=True, forgotten_emails=cfg.forgotten_emails) == [
        "missing@gmail.com",
        "reauth@gmail.com",
        "verify@gmail.com",
    ]


def test_build_unified_auth_url_contains_required_params():
    url = build_unified_auth_url("cid", "http://127.0.0.1:9999/oauth-callback", "st1", "user@gmail.com")
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    assert qs["access_type"] == ["offline"]
    assert qs["prompt"] == ["consent"]
    assert qs["login_hint"] == ["user@gmail.com"]
    assert qs["scope"] == [" ".join(UNIFIED_FULL_SCOPES)]


def test_is_safe_identifier_page_blocks_all_challenges():
    assert is_safe_identifier_page(
        "https://accounts.google.com/v3/signin/identifier?flowName=GlifWebSignIn",
        has_email_input=True,
        has_password_input=False,
        page_text_lower="sign in to continue",
    ) is True

    # Block password screen
    assert is_safe_identifier_page(
        "https://accounts.google.com/v3/signin/challenge/pwd",
        has_email_input=False,
        has_password_input=True,
    ) is False

    # Block reCAPTCHA iframe even on identifier URL
    assert is_safe_identifier_page(
        "https://accounts.google.com/v3/signin/identifier",
        has_email_input=True,
        has_password_input=False,
        has_recaptcha_iframe=True,
    ) is False

    # Block security code / QR / selfie / verify text
    for text in ("security code", "g.co/sc", "verify your info to continue", "scan the qr code", "take a selfie"):
        assert is_safe_identifier_page(
            "https://accounts.google.com/v3/signin/identifier",
            has_email_input=True,
            has_password_input=False,
            page_text_lower=text,
        ) is False


def test_classify_account_and_build_payload():
    cfg = RotatorConfig(ready_min_quota_fraction=0.20)
    tag, vblocked, reason, ct, proj, gf = classify_account_from_live_check(
        cfg,
        lca_status=200,
        lca_body={"ineligibleTiers": [{"reasonCode": "VALIDATION_REQUIRED"}]},
        quota_status=200,
        quota_body={"groups": [{"displayName": "Gemini Models", "buckets": [{"remainingFraction": 1.0}]}]},
    )
    assert (tag, vblocked, reason, gf) == ("verify", True, "VALIDATION_REQUIRED", None)

    tag2, vblocked2, _, _, _, gf2 = classify_account_from_live_check(
        cfg,
        lca_status=200,
        lca_body={"currentTier": {"id": "free-tier"}, "cloudaicompanionProject": "aicode-consumers"},
        quota_status=200,
        quota_body={"groups": [{"displayName": "Gemini Models", "buckets": [{"remainingFraction": 0.064}]}]},
    )
    assert (tag2, vblocked2, gf2) == ("eligible", False, 0.064)

    payload = build_manager_account_payload(
        email="User@Gmail.com",
        name="Test User",
        token_resp={"access_token": "at", "refresh_token": "rt", "expires_in": 3600},
        tag="verify",
        validation_blocked=True,
        project_id=None,
        existing_record={"id": "existing-uuid", "created_at": 123},
        now=1000,
    )
    assert payload["id"] == "existing-uuid"
    assert payload["email"] == "user@gmail.com"
    assert payload["token"]["oauth_client_key"] == "antigravity_unified"
    assert payload["token"]["is_gcp_tos"] is False
    assert payload["token"]["project_id"] is None
    assert payload["validation_blocked"] is True
    assert payload["tags"] == ["verify"]


def test_write_local_helper_pages_and_find_edge(tmp_path: Path):
    info_uri, open_uri = _write_local_helper_pages(
        str(tmp_path),
        "test@gmail.com",
        "https://accounts.google.com/o/oauth2/v2/auth?a=1&b=2",
        1,
        10,
    )
    assert info_uri.startswith("file:///")
    assert open_uri.startswith("file:///")
    open_html = (tmp_path / "open.html").read_text(encoding="utf-8")
    assert "http-equiv='refresh'" in open_html
    assert "a=1&amp;b=2" in open_html
    info_html = (tmp_path / "info.html").read_text(encoding="utf-8")
    assert "test@gmail.com" in info_html
    assert Path(find_edge_executable()).is_file()


def test_extract_validation_url_validates_https_google_host(tmp_path: Path):
    good = {
        "ineligibleTiers": [
            {"reasonCode": "VALIDATION_REQUIRED", "validationUrl": "https://accounts.google.com/v3/signin/challenge?x=1&y=2"}
        ]
    }
    url, reasons = extract_validation_url(good)
    assert reasons == ["VALIDATION_REQUIRED"]
    assert url == "https://accounts.google.com/v3/signin/challenge?x=1&y=2"

    bad_host = {
        "ineligibleTiers": [
            {"reasonCode": "VALIDATION_REQUIRED", "validationUrl": "https://evil.example.com/phish"}
        ]
    }
    assert extract_validation_url(bad_host) == (None, ["VALIDATION_REQUIRED"])

    age_only = {"ineligibleTiers": [{"reasonCode": "RESTRICTED_AGE"}]}
    assert extract_validation_url(age_only) == (None, ["RESTRICTED_AGE"])

    info_uri, open_uri = _write_verify_helper_pages(
        str(tmp_path), "v@gmail.com", "https://accounts.google.com/check?a=1&b=2", 1, 35
    )
    assert info_uri.startswith("file:///") and open_uri.startswith("file:///")
    assert "a=1&amp;b=2" in (tmp_path / "open.html").read_text(encoding="utf-8")
    info_text = (tmp_path / "info.html").read_text(encoding="utf-8")
    assert "v@gmail.com" in info_text
    assert "Copy" in info_text
