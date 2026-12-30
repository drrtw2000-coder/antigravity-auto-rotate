import json
import time
from pathlib import Path

from antigravity_rotator.config import RotatorConfig
from antigravity_rotator.eligibility import (
    LOAD_CODE_ASSIST_URL,
    QUOTA_SUMMARY_URL,
    filter_candidates,
    load_account_records,
    parse_load_code_assist,
    parse_quota_summary,
    select_next_account,
)
from antigravity_rotator.state import RotatorState


def _write_acc(acc_dir: Path, acc_id: str, email: str, tags, proj="aicode-consumers", ckey="antigravity_unified", disabled=False, exp_offset=3600):
    acc_dir.mkdir(parents=True, exist_ok=True)
    data = {
        "id": acc_id,
        "email": email,
        "tags": tags,
        "disabled": disabled,
        "banned": False,
        "validation_blocked": False,
        "token": {
            "access_token": f"tok-{acc_id}",
            "expiry_timestamp": time.time() + exp_offset,
            "project_id": proj,
            "oauth_client_key": ckey,
        },
    }
    (acc_dir / f"{acc_id}.json").write_text(json.dumps(data), encoding="utf-8")


def test_filter_candidates_excludes_verify_reauth_and_disabled(tmp_path: Path):
    acc_dir = tmp_path / "accounts"
    _write_acc(acc_dir, "1", "ready@gmail.com", ["ready"])
    _write_acc(acc_dir, "2", "elig@gmail.com", ["eligible"])
    _write_acc(acc_dir, "3", "verify@gmail.com", ["verify"], proj=None)
    _write_acc(acc_dir, "4", "reauth@gmail.com", ["reauth"], ckey="antigravity_enterprise")
    _write_acc(acc_dir, "5", "dis@gmail.com", ["ready"], disabled=True)
    _write_acc(acc_dir, "6", "untagged-ok@gmail.com", [], proj="aicode-consumers")
    _write_acc(acc_dir, "7", "untagged-noproj@gmail.com", [], proj=None)

    cfg = RotatorConfig(state_dir=str(tmp_path / "state"), accounts_dir=str(acc_dir))
    cands = filter_candidates(load_account_records(cfg), cfg)
    assert [c.email for c in cands] == ["ready@gmail.com", "elig@gmail.com", "untagged-ok@gmail.com"]


def test_parse_load_code_assist_rejects_validation_required_and_missing_project():
    ok, reason, ct, proj = parse_load_code_assist(
        200,
        {
            "currentTier": {"id": "free-tier"},
            "cloudaicompanionProject": "aicode-consumers",
            "ineligibleTiers": [],
        },
    )
    assert (ok, reason, ct, proj) == (True, "eligible", "free-tier", "aicode-consumers")

    ok2, reason2, _, _ = parse_load_code_assist(
        200,
        {
            "allowedTiers": [{"id": "standard-tier"}],
            "ineligibleTiers": [{"tierId": "free-tier", "reasonCode": "VALIDATION_REQUIRED"}],
        },
    )
    assert ok2 is False
    assert reason2 == "VALIDATION_REQUIRED"

    ok3, _, _, _ = parse_load_code_assist(200, {"currentTier": {"id": "free-tier"}})
    assert ok3 is False


def test_parse_quota_summary_takes_min_of_buckets():
    body = {
        "groups": [
            {
                "displayName": "Gemini Models",
                "buckets": [
                    {"bucketId": "gemini-weekly", "window": "weekly", "remainingFraction": 0.42, "resetTime": "2026-12-31T00:00:00Z"},
                ],
            },
            {
                "displayName": "Claude and GPT models",
                "buckets": [
                    {"bucketId": "3p-weekly", "window": "weekly", "remainingFraction": 0.8},
                    {"bucketId": "3p-5h", "window": "5h", "remainingFraction": 0.15, "resetTime": "2026-12-27T12:00:00Z"},
                ],
            },
        ]
    }
    gf, gr, tf, tr = parse_quota_summary(body)
    assert gf == 0.42
    assert gr == "2026-12-31T00:00:00Z"
    assert tf == 0.15
    assert tr == "2026-12-27T12:00:00Z"


def test_select_next_account_skips_validation_required_and_empty_quota(tmp_path: Path):
    acc_dir = tmp_path / "accounts"
    _write_acc(acc_dir, "a", "active@gmail.com", ["ready"])
    _write_acc(acc_dir, "b", "regressed@gmail.com", ["ready"])
    _write_acc(acc_dir, "c", "empty@gmail.com", ["ready"])
    _write_acc(acc_dir, "d", "good-low@gmail.com", ["eligible"])
    _write_acc(acc_dir, "e", "good-high@gmail.com", ["ready"])

    cfg = RotatorConfig(state_dir=str(tmp_path / "state"), accounts_dir=str(acc_dir), min_quota_fraction=0.05)
    state = RotatorState()

    responses = {
        "tok-b": ("VALIDATION_REQUIRED", 1.0),
        "tok-c": ("eligible", 0.0),
        "tok-d": ("eligible", 0.08),
        "tok-e": ("eligible", 0.91),
    }

    def fake_post(url, headers, body):
        tok = headers["Authorization"].split(" ", 1)[1]
        kind, frac = responses[tok]
        if url == LOAD_CODE_ASSIST_URL:
            if kind == "VALIDATION_REQUIRED":
                return 200, {"ineligibleTiers": [{"tierId": "free-tier", "reasonCode": "VALIDATION_REQUIRED"}]}
            return 200, {"currentTier": {"id": "free-tier"}, "cloudaicompanionProject": "aicode-consumers"}
        assert url == QUOTA_SUMMARY_URL
        return 200, {
            "groups": [
                {
                    "displayName": "Gemini Models",
                    "buckets": [{"bucketId": "gemini-weekly", "remainingFraction": frac, "resetTime": "2027-01-01T00:00:00Z"}],
                }
            ]
        }

    picked, checked = select_next_account(
        cfg, state, current_email="active@gmail.com", pool="gemini", http_post=fake_post, refresh_fn=lambda *_: False
    )
    assert picked is not None
    assert picked.email == "good-high@gmail.com"
    assert state.is_ineligible("regressed@gmail.com")
    assert state.is_exhausted("empty@gmail.com", "gemini")
    assert len(checked) == 4


def test_select_next_account_refreshes_expired_token(tmp_path: Path):
    acc_dir = tmp_path / "accounts"
    _write_acc(acc_dir, "old", "old@gmail.com", ["ready"], exp_offset=-100)
    cfg = RotatorConfig(state_dir=str(tmp_path / "state"), accounts_dir=str(acc_dir))
    state = RotatorState()
    called = []

    def fake_refresh(_cfg, aid):
        called.append(aid)
        _write_acc(acc_dir, aid, "old@gmail.com", ["ready"], exp_offset=3600)
        return True

    def fake_post(url, headers, body):
        if url == LOAD_CODE_ASSIST_URL:
            return 200, {"currentTier": {"id": "free-tier"}, "cloudaicompanionProject": "aicode-consumers"}
        return 200, {"groups": [{"displayName": "Gemini Models", "buckets": [{"bucketId": "gemini-weekly", "remainingFraction": 0.9}]}]}

    picked, _ = select_next_account(
        cfg, state, current_email="active@gmail.com", pool="gemini", http_post=fake_post, refresh_fn=fake_refresh
    )
    assert called == ["old"]
    assert picked is not None and picked.email == "old@gmail.com"
    assert picked.token_refreshed is True


def test_select_next_account_short_circuits_on_fresh_full_ready_account(tmp_path: Path):
    acc_dir = tmp_path / "accounts"
    # Alphabetically first is expired; second is fresh and at 100%; third should never be probed.
    _write_acc(acc_dir, "a_exp", "a-expired@gmail.com", ["ready"], exp_offset=-100)
    _write_acc(acc_dir, "b_full", "b-full@gmail.com", ["ready"], exp_offset=3600)
    _write_acc(acc_dir, "c_later", "c-later@gmail.com", ["ready"], exp_offset=3600)

    cfg = RotatorConfig(state_dir=str(tmp_path / "state"), accounts_dir=str(acc_dir))
    state = RotatorState()
    refreshed = []
    probed = []

    def fake_refresh(_cfg, aid):
        refreshed.append(aid)
        return False

    def fake_post(url, headers, body):
        tok = headers["Authorization"].split(" ", 1)[1]
        if url == LOAD_CODE_ASSIST_URL:
            probed.append(tok)
            return 200, {"currentTier": {"id": "free-tier"}, "cloudaicompanionProject": "aicode-consumers"}
        return 200, {"groups": [{"displayName": "Gemini Models", "buckets": [{"bucketId": "gemini-weekly", "remainingFraction": 1.0}]}]}

    picked, checked = select_next_account(
        cfg, state, current_email="active@gmail.com", pool="gemini", http_post=fake_post, refresh_fn=fake_refresh
    )
    assert picked is not None and picked.email == "b-full@gmail.com"
    assert refreshed == []
    assert probed == ["tok-b_full"]
    assert len(checked) == 1


def test_select_next_account_reprobes_exhausted_cooldowns_when_no_candidate_viable(tmp_path: Path):
    acc_dir = tmp_path / "accounts"
    _write_acc(acc_dir, "a", "active@gmail.com", ["ready"])
    _write_acc(acc_dir, "r", "reset-early@gmail.com", ["ready"], exp_offset=3600)

    cfg = RotatorConfig(state_dir=str(tmp_path / "state"), accounts_dir=str(acc_dir))
    state = RotatorState()
    now = time.time()
    state.mark_exhausted("reset-early@gmail.com", "gemini", now + 86400)

    def fake_post(url, headers, body):
        if url == LOAD_CODE_ASSIST_URL:
            return 200, {"currentTier": {"id": "free-tier"}, "cloudaicompanionProject": "aicode-consumers"}
        return 200, {"groups": [{"displayName": "Gemini Models", "buckets": [{"bucketId": "gemini-weekly", "remainingFraction": 1.0}]}]}

    picked, _ = select_next_account(
        cfg, state, current_email="active@gmail.com", pool="gemini", http_post=fake_post, refresh_fn=lambda *_: False, now=now
    )
    assert picked is not None and picked.email == "reset-early@gmail.com"
    assert state.is_exhausted("reset-early@gmail.com", "gemini", now=now) is False


def test_select_next_account_expiring_soon_picks_soonest_over_tag_rank(tmp_path: Path):
    acc_dir = tmp_path / "accounts"
    _write_acc(acc_dir, "later", "ready-later@gmail.com", ["ready"], exp_offset=3600)
    _write_acc(acc_dir, "soon", "eligible-soon@gmail.com", ["eligible"], exp_offset=3600)
    cfg = RotatorConfig(
        state_dir=str(tmp_path / "state"),
        accounts_dir=str(acc_dir),
        strategy="expiring-soon",
    )
    state = RotatorState()
    resets = {
        "tok-later": "2027-01-06T00:00:00Z",
        "tok-soon": "2026-12-31T08:00:00Z",
    }

    def fake_post(url, headers, body):
        tok = headers["Authorization"].split(" ", 1)[1]
        if url == LOAD_CODE_ASSIST_URL:
            return 200, {"currentTier": {"id": "free-tier"}, "cloudaicompanionProject": "aicode-consumers"}
        return 200, {
            "groups": [
                {
                    "displayName": "Gemini Models",
                    "buckets": [{"bucketId": "gemini-weekly", "remainingFraction": 1.0, "resetTime": resets[tok]}],
                }
            ]
        }

    picked, checked = select_next_account(
        cfg, state, current_email="active@gmail.com", pool="gemini", http_post=fake_post, refresh_fn=lambda *_: False
    )
    assert picked is not None and picked.email == "eligible-soon@gmail.com"
    assert len(checked) == 2


def test_check_account_live_retries_once_on_401(tmp_path: Path):
    acc_dir = tmp_path / "accounts"
    _write_acc(acc_dir, "stale", "stale@gmail.com", ["ready"], exp_offset=3600)
    cfg = RotatorConfig(state_dir=str(tmp_path / "state"), accounts_dir=str(acc_dir))
    state = RotatorState()
    refreshes = []

    def fake_refresh(_cfg, aid):
        refreshes.append(aid)
        _write_acc(acc_dir, aid, "stale@gmail.com", ["ready"], exp_offset=3600)
        # Swap token string so fake_post accepts it
        p = acc_dir / f"{aid}.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["token"]["access_token"] = "tok-fresh"
        p.write_text(json.dumps(d), encoding="utf-8")
        return True

    def fake_post(url, headers, body):
        tok = headers["Authorization"].split(" ", 1)[1]
        if url == LOAD_CODE_ASSIST_URL:
            if tok != "tok-fresh":
                return 401, {"error": {"message": "invalid authentication credentials"}}
            return 200, {"currentTier": {"id": "free-tier"}, "cloudaicompanionProject": "aicode-consumers"}
        return 200, {"groups": [{"displayName": "Gemini Models", "buckets": [{"bucketId": "gemini-weekly", "remainingFraction": 0.88}]}]}

    picked, _ = select_next_account(
        cfg, state, current_email="active@gmail.com", pool="gemini", http_post=fake_post, refresh_fn=fake_refresh
    )
    assert refreshes == ["stale"]
    assert picked is not None and picked.email == "stale@gmail.com"
    assert picked.token_refreshed is True
    assert picked.gemini_fraction == 0.88


def test_prewarm_next_tokens_targets_soonest_expiring_candidates(tmp_path: Path):
    from antigravity_rotator.eligibility import prewarm_next_tokens

    acc_dir = tmp_path / "accounts"
    acc_dir.mkdir()
    now = 1_800_000_000.0

    def _make(aid, email, tags, reset_iso, exp_off, groups=1):
        (acc_dir / f"{aid}.json").write_text(
            json.dumps(
                {
                    "id": aid,
                    "email": email,
                    "tags": tags,
                    "disabled": False,
                    "banned": False,
                    "validation_blocked": False,
                    "token": {
                        "access_token": f"tok-{aid}",
                        "expiry_timestamp": now + exp_off,
                        "project_id": "aicode-consumers",
                        "oauth_client_key": "antigravity_unified",
                    },
                    "quota": {
                        "quota_groups": (
                            [{"display_name": "Gemini Models", "buckets": [{"reset_time": reset_iso}]}]
                            if groups > 0
                            else []
                        )
                    },
                }
            ),
            encoding="utf-8",
        )

    _make("1", "later@gmail.com", ["ready"], "2027-01-06T00:00:00Z", -10)
    _make("2", "soon-expired@gmail.com", ["eligible"], "2026-12-31T01:00:00Z", -10)
    _make("3", "soon-fresh@gmail.com", ["ready"], "2026-12-31T02:00:00Z", 3600)
    _make("4", "empty-groups@gmail.com", ["ready"], "2026-12-30T23:00:00Z", -10, groups=0)

    cfg = RotatorConfig(
        state_dir=str(tmp_path / "state"),
        accounts_dir=str(acc_dir),
        strategy="expiring-soon",
        prewarm_top_n=2,
        prewarm_min_ttl_seconds=600,
    )
    refreshed = []
    out = prewarm_next_tokens(
        cfg,
        RotatorState(),
        current_email="active@gmail.com",
        refresh_fn=lambda _c, aid: (refreshed.append(aid), True)[1],
        now=now,
    )
    # empty-groups skipped; top 2 are soon-expired (needs refresh) and soon-fresh (already fresh)
    assert refreshed == ["2"]
    assert out == ["soon-expired@gmail.com"]
