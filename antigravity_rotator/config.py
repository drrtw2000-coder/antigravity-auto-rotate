"""Configuration model and defaults for Antigravity Auto-Rotate."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


def default_home() -> Path:
    return Path.home()


def default_am_exe() -> str:
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        return str(Path(local_app) / "Antigravity Manager" / "am.exe")
    return str(default_home() / "AppData" / "Local" / "Antigravity Manager" / "am.exe")


def default_state_dir() -> Path:
    return default_home() / ".antigravity_tools" / "auto-rotate"


@dataclass
class RotatorConfig:
    enabled: bool = True
    state_dir: str = field(default_factory=lambda: str(default_state_dir()))
    accounts_dir: str = field(
        default_factory=lambda: str(default_home() / ".antigravity_tools" / "accounts")
    )
    accounts_index: str = field(
        default_factory=lambda: str(default_home() / ".antigravity_tools" / "accounts.json")
    )
    am_exe: str = field(default_factory=default_am_exe)
    daemon_dir: str = field(
        default_factory=lambda: str(default_home() / ".gemini" / "antigravity" / "daemon")
    )
    brain_dir: str = field(
        default_factory=lambda: str(default_home() / ".gemini" / "antigravity" / "brain")
    )
    hooks_json: str = field(
        default_factory=lambda: str(default_home() / ".gemini" / "config" / "hooks.json")
    )
    old_accounts_csv: str = ""
    am_auth_source: str = ""
    forgotten_emails: list[str] = field(default_factory=list)
    ready_min_quota_fraction: float = 0.20

    # Account eligibility & pool selection
    allowed_tags: list[str] = field(default_factory=lambda: ["ready", "eligible"])
    blocked_tags: list[str] = field(default_factory=lambda: ["verify", "reauth"])
    include_untagged_with_project: bool = True
    excluded_emails: list[str] = field(default_factory=list)
    strategy: str = "max-quota"  # "max-quota" | "expiring-soon"
    min_quota_fraction: float = 0.08
    verify_live_load_code_assist: bool = True
    token_min_ttl_seconds: int = 180
    ineligible_cooldown_seconds: int = 6 * 3600
    default_exhausted_cooldown_seconds: int = 3600
    prewarm_enabled: bool = True
    prewarm_top_n: int = 3
    prewarm_min_ttl_seconds: int = 600
    prewarm_interval_seconds: int = 2400

    # Trigger rules
    rotate_on_quota_exhausted: bool = True
    rotate_on_ineligible_403: bool = True
    rotate_on_unauthorized_client: bool = True

    # Safety & rate limiting
    debounce_seconds: float = 2.0
    poll_interval_seconds: float = 0.5
    cooldown_seconds: int = 60
    max_rotations_per_hour: int = 10
    switch_timeout_seconds: int = 45
    hub_ready_timeout_seconds: int = 45
    refresh_timeout_seconds: int = 30

    # Mid-session resume & notifications
    resume_enabled: bool = True
    resume_running_sessions: bool = True
    resume_mode: str = "create-handoff"  # "create-handoff" | "notify-only"
    toast_enabled: bool = True

    @property
    def config_path(self) -> Path:
        return Path(self.state_dir) / "config.json"

    @property
    def queue_dir(self) -> Path:
        return Path(self.state_dir) / "queue"

    @property
    def backups_dir(self) -> Path:
        return Path(self.state_dir) / "backups"

    @property
    def state_path(self) -> Path:
        return Path(self.state_dir) / "state.json"

    @property
    def events_path(self) -> Path:
        return Path(self.state_dir) / "events.jsonl"

    @property
    def lock_path(self) -> Path:
        return Path(self.state_dir) / "watcher.lock"

    @property
    def watcher_log_path(self) -> Path:
        return Path(self.state_dir) / "watcher.log"

    @property
    def switch_log_path(self) -> Path:
        return Path(self.state_dir) / "switch.log"

    @property
    def last_handoff_path(self) -> Path:
        return Path(self.state_dir) / "last-handoff.md"

    @property
    def handoffs_dir(self) -> Path:
        return Path(self.state_dir) / "handoffs"

    @property
    def hook_heartbeat_path(self) -> Path:
        return Path(self.state_dir) / "hook-heartbeat.json"

    @property
    def last_onboard_report_path(self) -> Path:
        return Path(self.state_dir) / "last-onboard-report.json"

    @property
    def last_verify_report_path(self) -> Path:
        return Path(self.state_dir) / "last-verify-report.json"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RotatorConfig":
        known = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in known}
        return cls(**filtered)


def load_config(config_path: Path | None = None) -> RotatorConfig:
    path = config_path or (default_state_dir() / "config.json")
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return RotatorConfig.from_dict(raw)
        except (OSError, json.JSONDecodeError):
            pass
    return RotatorConfig(state_dir=str(path.parent))


def save_config(cfg: RotatorConfig) -> Path:
    from .state import atomic_write_json

    atomic_write_json(cfg.config_path, cfg.to_dict())
    return cfg.config_path
