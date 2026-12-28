"""Safe detached am.exe switcher wrapper, active account probe, and Windows toast."""

from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path

from .config import RotatorConfig

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def parse_active_app_account(output: str) -> str | None:
    """Extract active Classic Desktop App email from `am.exe current` table output."""
    for line in output.splitlines():
        if "Antigravity App" in line:
            m = _EMAIL_RE.search(line)
            if m:
                return m.group(0)
    return None


def get_active_app_account(cfg: RotatorConfig) -> str | None:
    am_path = Path(cfg.am_exe)
    if not am_path.is_file():
        return None
    creationflags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    try:
        res = subprocess.run(
            [str(am_path), "current"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=creationflags,
            check=False,
        )
        return parse_active_app_account(res.stdout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def switch_app_account(cfg: RotatorConfig, target_email: str) -> tuple[bool, str]:
    """Run `am.exe switch <email> --target app --restart` without inherited stdout pipes.

    Per upstream Windows findings, launched Antigravity children inherit stdout,
    so piping `am.exe` stdout can hang. Redirecting stdout/stderr to a log file
    and spawning detached avoids hangs cleanly.
    """
    am_path = Path(cfg.am_exe)
    if not am_path.is_file():
        return False, f"am.exe not found at {am_path}"

    cfg.switch_log_path.parent.mkdir(parents=True, exist_ok=True)
    flags = 0
    if hasattr(subprocess, "DETACHED_PROCESS"):
        flags |= subprocess.DETACHED_PROCESS
    if hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
        flags |= subprocess.CREATE_NEW_PROCESS_GROUP
    if hasattr(subprocess, "CREATE_NO_WINDOW"):
        flags |= subprocess.CREATE_NO_WINDOW

    with open(cfg.switch_log_path, "a", encoding="utf-8") as log_fh:
        log_fh.write(f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] switching app -> {target_email}\n")
        log_fh.flush()
        proc = subprocess.Popen(
            [str(am_path), "switch", target_email, "--target", "app", "--restart"],
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=log_fh,
            close_fds=True,
            creationflags=flags,
        )

    deadline = time.time() + cfg.switch_timeout_seconds
    exit_code: int | None = None
    while time.time() < deadline:
        exit_code = proc.poll()
        if exit_code is not None:
            break
        time.sleep(0.5)

    # Confirm active account via `am.exe current`
    verify_deadline = time.time() + 15
    last_active: str | None = None
    while time.time() < verify_deadline:
        last_active = get_active_app_account(cfg)
        if last_active and last_active.lower() == target_email.lower():
            return True, f"switched and verified active={last_active} (am_exit={exit_code})"
        time.sleep(1.0)

    if exit_code is not None and exit_code != 0:
        return False, f"am switch failed with exit={exit_code} (active={last_active})"
    return False, f"am switch did not confirm active={target_email} (active={last_active}, exit={exit_code})"


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def send_toast(cfg: RotatorConfig, title: str, message: str) -> None:
    """Best-effort Windows toast notification (no external packages)."""
    if not cfg.toast_enabled:
        return
    t = _xml_escape(title[:80])
    m = _xml_escape(message[:200])
    ps = (
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null;"
        "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null;"
        f"$xml = New-Object Windows.Data.Xml.Dom.XmlDocument; $xml.LoadXml(\"<toast><visual><binding template='ToastGeneric'><text>{t}</text><text>{m}</text></binding></visual></toast>\");"
        "$toast = [Windows.UI.Notifications.ToastNotification]::new($xml);"
        "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Antigravity Auto-Rotate').Show($toast)"
    )
    creationflags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            creationflags=creationflags,
            check=False,
        )
    except Exception:
        pass
