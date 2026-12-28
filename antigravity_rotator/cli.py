"""Command-line interface for Antigravity Auto-Rotate."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .config import RotatorConfig, load_config, save_config
from .eligibility import inspect_pool, select_next_account
from .hook import run_hook_stdin
from .onboard import (
    compute_pool_diff,
    recheck_verify_accounts,
    run_onboard_batch,
    run_verify_assisted_batch,
    select_onboard_candidates,
)
from .resume import build_handoff_prompt, find_live_hub
from .state import atomic_write_json, load_hook_heartbeat, load_state, read_queued_events, save_state, single_instance_lock
from .switcher import get_active_app_account
from .watcher import process_queued_events, run_watcher

HOOK_BLOCK_NAME = "antigravity-auto-rotate"
TASK_NAME = "AntigravityAutoRotate"
RUN_REG_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def _launcher_script() -> Path:
    return Path(__file__).resolve().parent.parent / "rotate.py"


def _pythonw_exe() -> Path:
    py = Path(sys.executable)
    pw = py.with_name("pythonw.exe")
    return pw if pw.is_file() else py


def _hook_command() -> str:
    py_exe = str(Path(sys.executable)).replace("\\", "/")
    script = str(_launcher_script()).replace("\\", "/")
    return f'"{py_exe}" "{script}" hook'


def _read_hooks(cfg: RotatorConfig) -> dict:
    p = Path(cfg.hooks_json)
    if not p.is_file():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def _backup_hooks(cfg: RotatorConfig) -> Path | None:
    p = Path(cfg.hooks_json)
    if not p.is_file():
        return None
    cfg.backups_dir.mkdir(parents=True, exist_ok=True)
    dst = cfg.backups_dir / f"hooks-{time.strftime('%Y%m%d-%H%M%S')}.json"
    shutil.copy2(p, dst)
    return dst


def cmd_enable_hook(cfg: RotatorConfig) -> int:
    bk = _backup_hooks(cfg)
    data = _read_hooks(cfg)
    data[HOOK_BLOCK_NAME] = {
        "enabled": True,
        "Stop": [
            {
                "type": "command",
                "command": _hook_command(),
                "timeout": 10,
            }
        ],
    }
    atomic_write_json(Path(cfg.hooks_json), data)
    print(f"Enabled hook '{HOOK_BLOCK_NAME}' in {cfg.hooks_json}")
    if bk:
        print(f"Backup saved: {bk}")
    return 0


def cmd_disable_hook(cfg: RotatorConfig) -> int:
    bk = _backup_hooks(cfg)
    data = _read_hooks(cfg)
    if HOOK_BLOCK_NAME in data:
        del data[HOOK_BLOCK_NAME]
        atomic_write_json(Path(cfg.hooks_json), data)
        print(f"Removed hook '{HOOK_BLOCK_NAME}' from {cfg.hooks_json}")
        if bk:
            print(f"Backup saved: {bk}")
    else:
        print(f"Hook '{HOOK_BLOCK_NAME}' was not present.")
    return 0


def _watcher_running(cfg: RotatorConfig) -> bool:
    with single_instance_lock(cfg.lock_path) as acquired:
        return not acquired


def _task_installed() -> bool:
    if sys.platform == "win32":
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_KEY, 0, winreg.KEY_READ) as key:
                val, _ = winreg.QueryValueEx(key, TASK_NAME)
                return bool(val)
        except OSError:
            return False
    res = subprocess.run(
        ["schtasks", "/query", "/tn", TASK_NAME],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    return res.returncode == 0


def _start_watcher_detached(cfg: RotatorConfig) -> int:
    pw = _pythonw_exe()
    script = _launcher_script()
    cmd = [str(pw), str(script), "watch"]
    if cfg.config_path.is_file():
        cmd = [str(pw), str(script), "--config", str(cfg.config_path), "watch"]

    if sys.platform == "win32":
        # Use WMI Win32_Process.Create so the watcher spawns under WmiPrvSE,
        # completely outside any parent Job Object (survives Antigravity restarts).
        cmdline = subprocess.list2cmdline(cmd)
        ps_cmd = (
            "$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create "
            f"-Arguments @{{ CommandLine = '{cmdline.replace(chr(39), chr(39)*2)}' }}; "
            "if ($r.ReturnValue -eq 0) { Write-Output $r.ProcessId } else { exit $r.ReturnValue }"
        )
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_cmd],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip().isdigit():
            return int(res.stdout.strip())

    flags = 0
    for name in ("CREATE_BREAKAWAY_FROM_JOB", "DETACHED_PROCESS", "CREATE_NEW_PROCESS_GROUP", "CREATE_NO_WINDOW"):
        flags |= getattr(subprocess, name, 0)
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=flags,
        )
    except OSError:
        flags &= ~getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0)
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=flags,
        )
    return proc.pid


def cmd_install_task(cfg: RotatorConfig, start_now: bool = True) -> int:
    pw = _pythonw_exe()
    script = _launcher_script()
    tr = f'"{pw}" "{script}" watch'
    if sys.platform == "win32":
        import winreg

        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_REG_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, TASK_NAME, 0, winreg.REG_SZ, tr)
        print(f"Registered HKCU Run autostart '{TASK_NAME}' -> {tr}")
    else:
        res = subprocess.run(
            ["schtasks", "/create", "/tn", TASK_NAME, "/tr", tr, "/sc", "ONLOGON", "/f"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            print(f"Failed to register Scheduled Task: {res.stderr.strip() or res.stdout.strip()}")
            return 1
        print(f"Installed Scheduled Task '{TASK_NAME}' -> {tr}")
    if start_now:
        if _watcher_running(cfg):
            print("Watcher is already running.")
        else:
            pid = _start_watcher_detached(cfg)
            print(f"Started background watcher (pid={pid})")
    return 0


def cmd_uninstall_task() -> int:
    if sys.platform == "win32":
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_KEY, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, TASK_NAME)
            print(f"Removed HKCU Run autostart '{TASK_NAME}'.")
        except FileNotFoundError:
            print(f"HKCU Run autostart '{TASK_NAME}' was not present.")
        except OSError as exc:
            print(f"Failed to remove HKCU Run autostart: {exc}")
            return 1
        return 0
    subprocess.run(
        ["schtasks", "/end", "/tn", TASK_NAME],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )
    res = subprocess.run(
        ["schtasks", "/delete", "/tn", TASK_NAME, "/f"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0:
        print(f"Deleted Scheduled Task '{TASK_NAME}'.")
        return 0
    print(f"Task delete returned {res.returncode}: {res.stderr.strip() or res.stdout.strip()}")
    return res.returncode


def cmd_check_pool(cfg: RotatorConfig) -> int:
    active = get_active_app_account(cfg)
    results = inspect_pool(cfg)
    print(f"Active Desktop App account: {active or '(unknown)'}")
    print(f"{'Email':<30} {'Tags':<12} {'Eligible':<9} {'Gemini':<8} {'3P':<8} {'Reset (Gemini)':<22} Reason")
    print("-" * 112)
    for r in results:
        gp = f"{r.gemini_fraction*100:.1f}%" if r.gemini_fraction is not None else "-"
        tp = f"{r.three_p_fraction*100:.1f}%" if r.three_p_fraction is not None else "-"
        mark = "*" if active and r.email.lower() == active.lower() else " "
        print(
            f"{mark}{r.email:<29} {','.join(r.tags):<12} {str(r.eligible):<9} {gp:<8} {tp:<8} {str(r.gemini_reset_time or '-'):<22} {r.reason}"
        )
    return 0


def cmd_status(cfg: RotatorConfig) -> int:
    hooks = _read_hooks(cfg) if Path(cfg.hooks_json).is_file() else {}
    hook_ok = HOOK_BLOCK_NAME in hooks and hooks[HOOK_BLOCK_NAME].get("enabled", True)
    state = load_state(cfg)
    hub = find_live_hub(Path(cfg.daemon_dir))
    print(f"Config path      : {cfg.config_path} (exists={cfg.config_path.is_file()})")
    print(f"Enabled          : {cfg.enabled}")
    print(f"Active App       : {get_active_app_account(cfg) or '(unknown)'}")
    print(f"Live Hub         : {f'pid={hub.pid} port={hub.http_port} v={hub.ls_version}' if hub else 'none'}")
    print(f"Hook installed   : {hook_ok} ({HOOK_BLOCK_NAME})")
    print(f"Autostart set    : {_task_installed()} ({TASK_NAME})")
    print(f"Watcher running  : {_watcher_running(cfg)}")
    print(f"Queued events    : {len(read_queued_events(cfg))}")
    hb = load_hook_heartbeat(cfg)
    if hb and hb.get("last_invoked_at"):
        ts_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(hb["last_invoked_at"])))
        print(
            f"Last hook call   : {ts_str} (event={hb.get('last_event')} term={hb.get('last_term_reason')} kind={hb.get('last_kind')} rotate={hb.get('last_should_rotate')} count={hb.get('invocations')})"
        )
    else:
        print("Last hook call   : none recorded yet")
    print(f"Rotations (1h)   : {state.rotations_in_last_hour()} / {cfg.max_rotations_per_hour}")
    print(f"Exhausted cools  : {state.exhausted_until}")
    print(f"Ineligible cools : {state.ineligible_until}")
    if cfg.events_path.is_file():
        lines = cfg.events_path.read_text(encoding="utf-8", errors="replace").splitlines()[-5:]
        if lines:
            print("Recent events:")
            for ln in lines:
                print(f"  {ln}")
    return 0


def cmd_pool_diff(cfg: RotatorConfig) -> int:
    diff = compute_pool_diff(cfg)
    print(f"Old CSV accounts : {diff.csv_total} ({cfg.old_accounts_csv})")
    print(f"Manager store    : {diff.store_total}")
    print(f"  ready          : {len(diff.ready)} -> {', '.join(diff.ready)}")
    print(f"  eligible       : {len(diff.eligible)} -> {', '.join(diff.eligible)}")
    print(f"  verify         : {len(diff.verify)} -> {', '.join(diff.verify)}")
    print(f"  reauth         : {len(diff.reauth)} -> {', '.join(diff.reauth)}")
    if diff.other:
        print(f"  other          : {len(diff.other)} -> {', '.join(diff.other)}")
    print(f"  missing        : {len(diff.missing)} -> {', '.join(diff.missing)}")
    if diff.extra_in_store:
        print(f"  extra in store : {len(diff.extra_in_store)} -> {', '.join(diff.extra_in_store)}")
    if diff.forgotten_present:
        print(f"  forgotten skip : {len(diff.forgotten_present)} -> {', '.join(diff.forgotten_present)}")
    return 0


def cmd_recheck_verify(cfg: RotatorConfig, allow_refresh: bool, promote: bool = False) -> int:
    results = recheck_verify_accounts(cfg, allow_refresh=allow_refresh, promote=promote)
    cleared = [r for r in results if r.eligible]
    mode = "promote enabled" if promote else "read-only tags"
    print(f"Checked {len(results)} verify accounts ({mode}; allow_refresh={allow_refresh})")
    print(f"Cleared VALIDATION_REQUIRED: {len(cleared)}")
    print(f"{'Email':<32} {'Eligible':<9} {'Gemini':<8} {'3P':<8} {'Refreshed':<10} Reason")
    print("-" * 106)
    for r in results:
        gp = f"{r.gemini_fraction*100:.1f}%" if r.gemini_fraction is not None else "-"
        tp = f"{r.three_p_fraction*100:.1f}%" if r.three_p_fraction is not None else "-"
        print(
            f"{r.email:<32} {str(r.eligible):<9} {gp:<8} {tp:<8} {str(r.token_refreshed):<10} {r.reason}"
        )
    return 0


def cmd_verify_assisted(
    cfg: RotatorConfig,
    *,
    only_emails: list[str] | None,
    start_from: str | None,
    limit: int | None,
    timeout_seconds: int,
    poll_seconds: float,
    copy_email: bool,
    dry_run: bool,
) -> int:
    results = run_verify_assisted_batch(
        cfg,
        only_emails=only_emails,
        start_from=start_from,
        limit=limit,
        timeout_seconds=timeout_seconds,
        poll_seconds=poll_seconds,
        copy_email=copy_email,
        dry_run=dry_run,
    )
    cleared = sum(1 for r in results if r.status == "cleared")
    still = sum(1 for r in results if r.status == "still_verify")
    skipped = sum(1 for r in results if r.status == "skipped_restricted_age")
    print(
        f"\nVerify batch complete: cleared={cleared}, still_verify={still}, "
        f"skipped_restricted_age={skipped}, total={len(results)}. "
        f"Report: {cfg.last_verify_report_path}"
    )
    return 0


def cmd_onboard(
    cfg: RotatorConfig,
    *,
    group: str,
    include_forgotten: bool,
    only_emails: list[str] | None,
    limit: int | None,
    timeout_seconds: int,
    dry_run: bool,
) -> int:
    diff = compute_pool_diff(cfg)
    targets = select_onboard_candidates(
        diff,
        group,
        skip_forgotten=not include_forgotten,
        forgotten_emails=cfg.forgotten_emails,
        only_emails=only_emails,
        limit=limit,
    )
    print(f"Onboard group={group} candidates={len(targets)} skip_forgotten={not include_forgotten}")
    for i, em in enumerate(targets, 1):
        print(f"  {i:2d}. {em}")
    if dry_run or not targets:
        return 0
    results = run_onboard_batch(cfg, targets, timeout_seconds=timeout_seconds)
    imported = sum(1 for r in results if r.status == "imported")
    ready = sum(1 for r in results if r.status == "imported" and r.tag == "ready")
    eligible = sum(1 for r in results if r.status == "imported" and r.tag == "eligible")
    verify = sum(1 for r in results if r.status == "imported" and r.tag == "verify")
    print(
        f"\nBatch complete: {imported}/{len(results)} imported "
        f"(ready={ready}, eligible={eligible}, verify={verify}). "
        f"Report: {cfg.last_onboard_report_path}"
    )
    return 0


def cmd_dry_run(cfg: RotatorConfig, pool: str, conv_id: str | None) -> int:
    active = get_active_app_account(cfg)
    state = load_state(cfg)
    selected, checked = select_next_account(cfg, state, current_email=active, pool=pool)
    print(f"Current active account : {active or '(unknown)'}")
    print(f"Simulated pool         : {pool}")
    print(f"Checked candidates     : {len(checked)}")
    for c in checked:
        pct = c.pool_fraction(pool)
        pct_s = f"{pct*100:.1f}%" if pct is not None else "-"
        print(f"  - {c.email:<30} eligible={str(c.eligible):<5} {pool}={pct_s:<7} reason={c.reason}")
    if selected is None:
        print("DRY-RUN RESULT: no eligible account with sufficient quota.")
        return 2
    sel_pct = (selected.pool_fraction(pool) or 0.0) * 100.0
    print(f"DRY-RUN WOULD SWITCH   : {active} -> {selected.email} ({pool}={sel_pct:.1f}%)")
    sample_event = {
        "kind": "quota_exhausted",
        "pool": pool,
        "conversationId": conv_id or "dry-run-conv",
        "rootConversationId": conv_id or "dry-run-conv",
        "workspacePaths": [str(Path.cwd())],
        "lastUserInput": "Dry-run simulated quota exhaustion test",
        "errorSummary": "RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 10h0m0s.",
    }
    prompt = build_handoff_prompt(sample_event, old_email=active, new_email=selected.email)
    print("\nDRY-RUN HANDOFF PROMPT PREVIEW:\n" + "-" * 40)
    print(prompt)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Antigravity Desktop quota auto-rotator")
    parser.add_argument("--config", type=Path, default=None, help="Path to config.json")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("hook", help="Antigravity Stop hook stdin handler (fail-open)")
    sub.add_parser("watch", help="Run background queue watcher loop")
    p_ro = sub.add_parser("run-once", help="Process queued events once")
    p_ro.add_argument("--dry-run", action="store_true")
    sub.add_parser("status", help="Show rotator status")
    sub.add_parser("check-pool", help="Live read-only loadCodeAssist + quota table")
    sub.add_parser("pool-diff", help="Diff old CSV accounts against Manager store")
    p_rv = sub.add_parser("recheck-verify", help="Live-check verify-tagged accounts")
    p_rv.add_argument("--no-refresh", action="store_true", help="Do not call am.exe refresh for expired tokens")
    p_rv.add_argument("--promote", action="store_true", help="Promote cleared accounts to ready/eligible via am.exe")
    p_va = sub.add_parser("verify-assisted", help="Open fresh Google validationUrl in isolated temp Edge")
    p_va.add_argument("--email", action="append", dest="emails", default=None, help="Specific email(s) to verify")
    p_va.add_argument("--start-from", default=None, help="Skip sorted verify emails before this email")
    p_va.add_argument("--limit", type=int, default=None)
    p_va.add_argument("--timeout", type=int, default=300)
    p_va.add_argument("--poll", type=float, default=8.0)
    p_va.add_argument("--no-clipboard", action="store_true", help="Do not copy the email to the clipboard")
    p_va.add_argument("--dry-run", action="store_true")
    p_ob = sub.add_parser("onboard", help="Isolated temp-Edge assisted Unified OAuth onboarding")
    p_ob.add_argument("--group", choices=["missing", "reauth", "verify", "all"], default="missing")
    p_ob.add_argument("--include-forgotten", action="store_true")
    p_ob.add_argument("--email", action="append", dest="emails", default=None, help="Specific email(s) to onboard")
    p_ob.add_argument("--limit", type=int, default=None)
    p_ob.add_argument("--timeout", type=int, default=600)
    p_ob.add_argument("--dry-run", action="store_true")
    p_dr = sub.add_parser("dry-run", help="Simulate account rotation without switching Desktop")
    p_dr.add_argument("--pool", choices=["gemini", "3p"], default="gemini")
    p_dr.add_argument("--conversation-id", default=None)
    sub.add_parser("init-config", help="Write default config.json")
    sub.add_parser("enable-hook", help="Install Stop hook into ~/.gemini/config/hooks.json")
    sub.add_parser("disable-hook", help="Remove Stop hook from ~/.gemini/config/hooks.json")
    p_it = sub.add_parser("install-task", help="Install ONLOGON Scheduled Task running pythonw watcher")
    p_it.add_argument("--no-start", action="store_true")
    sub.add_parser("uninstall-task", help="Remove Scheduled Task")
    sub.add_parser("reset-cooldowns", help="Clear local exhausted/ineligible cooldowns")

    args = parser.parse_args(argv)
    if args.cmd == "hook":
        return run_hook_stdin()

    cfg = load_config(args.config)
    if args.cmd == "init-config":
        path = save_config(cfg)
        print(f"Wrote config: {path}")
        return 0
    if args.cmd == "watch":
        return run_watcher(cfg)
    if args.cmd == "run-once":
        out = process_queued_events(cfg, dry_run=args.dry_run, wait_debounce=False)
        print(f"{out.action}: {out.message}")
        return 0
    if args.cmd == "status":
        return cmd_status(cfg)
    if args.cmd == "check-pool":
        return cmd_check_pool(cfg)
    if args.cmd == "pool-diff":
        return cmd_pool_diff(cfg)
    if args.cmd == "recheck-verify":
        return cmd_recheck_verify(cfg, allow_refresh=not args.no_refresh, promote=args.promote)
    if args.cmd == "verify-assisted":
        return cmd_verify_assisted(
            cfg,
            only_emails=args.emails,
            start_from=args.start_from,
            limit=args.limit,
            timeout_seconds=args.timeout,
            poll_seconds=args.poll,
            copy_email=not args.no_clipboard,
            dry_run=args.dry_run,
        )
    if args.cmd == "onboard":
        return cmd_onboard(
            cfg,
            group=args.group,
            include_forgotten=args.include_forgotten,
            only_emails=args.emails,
            limit=args.limit,
            timeout_seconds=args.timeout,
            dry_run=args.dry_run,
        )
    if args.cmd == "dry-run":
        return cmd_dry_run(cfg, args.pool, args.conversation_id)
    if args.cmd == "enable-hook":
        return cmd_enable_hook(cfg)
    if args.cmd == "disable-hook":
        return cmd_disable_hook(cfg)
    if args.cmd == "install-task":
        return cmd_install_task(cfg, start_now=not args.no_start)
    if args.cmd == "uninstall-task":
        return cmd_uninstall_task()
    if args.cmd == "reset-cooldowns":
        st = load_state(cfg)
        st.clear_cooldowns()
        save_state(cfg, st)
        print("Cleared local cooldowns.")
        return 0
    return 1
