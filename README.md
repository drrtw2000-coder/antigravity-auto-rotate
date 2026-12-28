# Antigravity Auto-Rotate

Automatic quota-exhaustion account rotation and mid-session conversation resuming for **Antigravity Desktop** using Antigravity Manager (`am`) as the single account-store writer.

- **Zero Python runtime dependencies** (stdlib only, Python 3.10+).
- **Zero secrets stored in this repo** — OAuth tokens stay in your local Antigravity Manager store; optional onboarding reads OAuth client credentials from environment variables (`AGY_OAUTH_CLIENT_ID` / `AGY_OAUTH_CLIENT_SECRET`) or a user-configured local source file.
- **Fail-open `Stop` hook** — always returns `{"decision": ""}` and exits `0` in <50 ms so the agent loop never hangs.
- **Live eligibility gate** — never trusts cached 100% quota displays; verifies live `loadCodeAssist` (`currentTier`, `cloudaicompanionProject`, no `VALIDATION_REQUIRED`) and live `retrieveUserQuotaSummary` before switching.
- **Multi-session resume** — coalesces parent+child subagent errors per root conversation, snapshots top-level `RUN_STATE_RUNNING` conversations before Desktop restarts, preserves per-conversation redacted handoffs under `handoffs/`, and creates `[Resumed]` conversations via the local `ConversationService` API.
- **Not a Marketplace plugin** — intentionally distributed as a standalone CLI/watcher repo because it edits `~/.gemini/config/hooks.json`, registers OS autostart (`HKCU\...\Run` on Windows), and restarts Desktop via `am`.

## How it works

1. **`Stop` hook (`rotate.py hook`)**: Records a metadata-only heartbeat (`hook-heartbeat.json`, no prompts/errors/secrets), ignores normal stops and transient `MODEL_CAPACITY_EXHAUSTED` (2010), and writes an atomic event to `~/.antigravity_tools/auto-rotate/queue/`.
2. **Background watcher (`rotate.py watch`)**: Runs outside Antigravity's process tree so it survives Desktop restarts. Debounces simultaneous failures per `rootConversationId`, enforces cooldown (`60s`) and hourly cap (`10/hr`).
3. **Live eligibility check**: Skips `verify`, `reauth`, `disabled`, and `banned` accounts; refreshes expired tokens via `am refresh`; verifies live `loadCodeAssist` + remaining quota >= `min_quota_fraction`.
4. **Detached switch**: Snapshots running top-level conversations, executes `am switch <email> --target app --restart` with redirected stdout/stderr (avoiding Windows inherited-pipe hangs), and confirms via `am current`.
5. **Resume & handoff**: Waits for the restarted `language_server` hub (`daemon/hub_<port>.json`), writes secret-redacted handoffs under `handoffs/<conv>.md` and `last-handoff.md`, and creates `[Resumed]` conversations in the same `projectId`.

## Quick Install

Requires **Antigravity Desktop**, **Antigravity Manager (`am`)** with your accounts imported, and Python 3.10+.

```bash
git clone https://github.com/drrtw2000-coder/antigravity-auto-rotate.git
cd antigravity-auto-rotate

# Windows: use `py` or `python`
python3 rotate.py init-config     # Create ~/.antigravity_tools/auto-rotate/config.json
python3 rotate.py check-pool      # Read-only live eligibility + quota check
python3 rotate.py dry-run         # Simulate rotation without switching Desktop
python3 rotate.py enable-hook     # Install Stop hook (backs up hooks.json first)
python3 rotate.py install-task    # Register autostart & start detached watcher
python3 rotate.py status          # Check hook heartbeat, watcher, cooldowns, events
```

## Commands

```bash
python3 rotate.py status             # Show config, hook, watcher, heartbeat, cooldowns
python3 rotate.py check-pool         # Live read-only loadCodeAssist + quota table
python3 rotate.py dry-run            # Simulate rotation + handoff preview
python3 rotate.py pool-diff          # Diff optional old_accounts_csv vs Manager store
python3 rotate.py recheck-verify     # Live-check verify-tagged accounts (--promote optional)
python3 rotate.py onboard            # Assisted login via normal isolated Edge (no WebDriver)
python3 rotate.py verify-assisted    # Open Google validationUrl in isolated Edge + clipboard copy
python3 rotate.py disable-hook       # Remove Stop hook from hooks.json
python3 rotate.py uninstall-task     # Remove autostart entry
python3 rotate.py reset-cooldowns    # Clear local exhausted/ineligible cooldowns
```

### Optional Assisted Onboarding / Verification

`onboard` and `verify-assisted` intentionally launch **normal, unmodified Microsoft Edge** with a temporary `--user-data-dir` (zero WebDriver/automation flags, zero CAPTCHA/challenge bypassing, never prints OAuth URLs, codes, tokens, or validation URLs).

Set client credentials via environment variables before running `onboard`:

```bash
export AGY_OAUTH_CLIENT_ID="..."
export AGY_OAUTH_CLIENT_SECRET="..."
python3 rotate.py onboard --email user@example.com
```

*(Alternatively, point `am_auth_source` in `config.json` to your local Antigravity Manager checkout's `auth/mod.rs`.)*

## Configuration & State

All config, logs, and redacted handoffs live in `~/.antigravity_tools/auto-rotate/` (`config.json`, `state.json`, `events.jsonl`, `watcher.log`, `switch.log`, `hook-heartbeat.json`, `last-handoff.md`, `handoffs/`).

Notable `config.json` options:
- `old_accounts_csv`: optional CSV path (`email,...`) used by `pool-diff` / `onboard`
- `forgotten_emails`: optional list of emails skipped unless `--include-forgotten` is passed
- `ready_min_quota_fraction`: threshold separating `ready` vs `eligible` tags (default `0.20`)
- `min_quota_fraction`: minimum live quota required to rotate into an account (default `0.02`)
- `resume_running_sessions`: snapshot & resume mid-turn `RUN_STATE_RUNNING` conversations before restart (default `true`)
- `resume_mode`: `"create-handoff"` (default) or `"notify-only"`

## Development

```bash
python3 -m pytest -v
```

## License

[MIT](LICENSE)
