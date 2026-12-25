"""
FIXMATE Zero-Trust App & Folder Boundary Sandbox.

Prevents probes and desktop automation from wandering into:
- Personal user folders (%USERPROFILE%\Documents, Downloads, OneDrive, SharePoint)
- SSH / cloud / crypto credential directories (.ssh, .aws, .gnupg, .kube)
- Browser profile & credential stores (Chrome/Edge/Firefox User Data, Login Data, Cookies)
- Secret files (.env, *.pem, *.key, *.pfx, *.kdbx, credentials.json)
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple


def _user_profile() -> Path:
    return Path(os.environ.get("USERPROFILE") or Path.home()).resolve()


# Sensitive directory path segments that probes and automation may NEVER access
BLOCKED_PATH_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("personal_documents", re.compile(r"(?:^|[\\/])documents(?:[\\/]|$)", re.I)),
    ("personal_downloads", re.compile(r"(?:^|[\\/])downloads(?:[\\/]|$)", re.I)),
    ("cloud_sync_onedrive", re.compile(r"(?:^|[\\/])onedrive(?:\s*-\s*[^\\/]+)?(?:[\\/]|$)", re.I)),
    ("cloud_sync_sharepoint", re.compile(r"(?:^|[\\/])sharepoint(?:[\\/]|$)", re.I)),
    ("ssh_keys_dir", re.compile(r"(?:^|[\\/])\.ssh(?:[\\/]|$)", re.I)),
    ("aws_creds_dir", re.compile(r"(?:^|[\\/])\.aws(?:[\\/]|$)", re.I)),
    ("gnupg_dir", re.compile(r"(?:^|[\\/])\.gnupg(?:[\\/]|$)", re.I)),
    ("kube_dir", re.compile(r"(?:^|[\\/])\.kube(?:[\\/]|$)", re.I)),
    ("browser_chrome_profile", re.compile(r"google[\\/]chrome[\\/]user data", re.I)),
    ("browser_edge_profile", re.compile(r"microsoft[\\/]edge[\\/]user data", re.I)),
    ("browser_firefox_profile", re.compile(r"mozilla[\\/]firefox[\\/]profiles", re.I)),
    ("browser_login_data", re.compile(r"(?:^|[\\/])(?:login data|web data|cookies|local state)(?:$|\s)", re.I)),
    ("secret_file", re.compile(r"(?:^|[\\/\s'\"])(?:\.env|id_rsa|id_ed25519|credentials\.json|secrets\.json|ntds\.dit|[^\\/\s]+\.(?:pem|key|pfx|p12|kdbx))(?=$|[\s'\"])", re.I)),
]

# Shell folder URIs explicitly blocked from Zero-Trust workspace
BLOCKED_SHELL_URIS = {
    "shell:documents",
    "shell:personal",
    "shell:downloads",
    "shell:startup",
    "shell:common startup",
    "shell:appdata",
    "shell:local appdata",
}

# Foreground Explorer / app window titles indicating personal/cloud/secret folders
BLOCKED_EXPLORER_WINDOW_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("explorer_documents", re.compile(r"^(?:documents|my documents)(?:\s*-\s*file explorer)?$", re.I)),
    ("explorer_downloads", re.compile(r"^downloads(?:\s*-\s*file explorer)?$", re.I)),
    ("explorer_onedrive", re.compile(r"onedrive|sharepoint", re.I)),
    ("explorer_ssh", re.compile(r"\.ssh\b", re.I)),
]

# Explicitly approved system settings/diagnostic processes for Zero-Trust automation
ALLOWED_SYSTEM_PROCESSES = {
    "systemsettings.exe",
    "applicationframehost.exe",
    "explorer.exe",
    "control.exe",
    "mmc.exe",
    "taskmgr.exe",
    "msdt.exe",
    "rundll32.exe",
    "sihost.exe",
    "shellexperiencehost.exe",
    "searchhost.exe",
}


class ZeroTrustWorkspaceSandbox:
    """Enforces explicit App & Folder Boundary Sandboxing for probes and GUI automation."""

    def __init__(self, strict_app_allowlist: bool = False) -> None:
        self.strict_app_allowlist = strict_app_allowlist

    def validate_path_or_command(self, text: str) -> Tuple[bool, str]:
        """Block any command, URI, or path referencing protected personal, cloud, browser, or secret locations."""
        s = (text or "").strip()
        if not s:
            return True, ""

        low = s.lower()
        for uri in BLOCKED_SHELL_URIS:
            if uri in low:
                return False, f"Zero-Trust Sandbox blocked protected shell folder URI: '{uri}'."

        for rule_name, pat in BLOCKED_PATH_PATTERNS:
            if pat.search(s):
                return False, f"Zero-Trust Sandbox blocked access to protected folder/file boundary ({rule_name})."

        return True, ""

    def validate_foreground_boundary(
        self,
        *,
        window_title: str,
        process_name: str,
        micro_goal: str = "",
    ) -> Tuple[bool, str]:
        """Ensure desktop automation stays inside approved apps and outside personal/cloud folders."""
        title = (window_title or "").strip()
        proc = (process_name or "").strip().lower()

        # Check micro-goal text itself for forbidden paths/folders
        ok_goal, reason_goal = self.validate_path_or_command(micro_goal)
        if not ok_goal:
            return False, reason_goal

        # Check foreground window title for personal/cloud folder boundaries
        for rule_name, pat in BLOCKED_EXPLORER_WINDOW_PATTERNS:
            if title and pat.search(title):
                return False, f"Zero-Trust Sandbox blocked interaction with protected folder window '{title}' ({rule_name})."

        if self.strict_app_allowlist and proc and proc not in ALLOWED_SYSTEM_PROCESSES:
            return False, f"Zero-Trust Sandbox blocked non-allowlisted application process '{proc}'."

        return True, ""

    def get_policy_summary(self) -> Dict[str, Any]:
        return {
            "enabled": True,
            "strict_app_allowlist": self.strict_app_allowlist,
            "blocked_folder_categories": [name for name, _ in BLOCKED_PATH_PATTERNS],
            "blocked_shell_uris": sorted(BLOCKED_SHELL_URIS),
            "approved_system_processes": sorted(ALLOWED_SYSTEM_PROCESSES),
            "user_profile_protected": str(_user_profile()),
        }
