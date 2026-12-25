"""
FIXMATE Smart Startup & Background Bloat Optimizer (Boot-Time Profiler).

Audits real Windows startup entries from:
- HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run (1-click disable + auto-backup restore)
- HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run (read-only unless elevated)
- User Startup folder (%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup)

Cross-references every entry with live `psutil` processes to show real RAM (MB)
and CPU % footprint, protects essential OS/security entries, and backs up every
disabled entry to `agent/startup_backup.json` so nothing is ever lost.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import psutil


_DEFAULT_BACKUP_PATH = Path(__file__).resolve().parents[1] / "agent" / "startup_backup.json"
_RUN_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Run"

_PROTECTED_KEYWORDS = (
    "securityhealth",
    "windowsdefender",
    "msmpeng",
    "rtkaud",
    "realtek",
    "igfx",
    "nvbackend",
    "fixmate",
    "netra",
    "ctfmon",
    "explorer",
)

_HIGH_IMPACT_HINTS = (
    "teams", "discord", "steam", "epicgames", "onedrive", "spotify",
    "chrome", "msedge", "firefox", "slack", "zoom", "adobe", "docker",
    "utorrent", "bittorrent", "dropbox", "telegram", "whatsapp",
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_exe_name(command_str: str) -> str:
    raw = (command_str or "").strip()
    if not raw:
        return ""
    if raw.startswith('"'):
        m = re.match(r'^"([^"]+)"', raw)
        path_part = m.group(1) if m else raw
    else:
        m = re.match(r"^(.+?\.(?:exe|bat|cmd|lnk|vbs|ps1))\b", raw, re.I)
        path_part = m.group(1) if m else raw.split()[0]
    return Path(path_part).name.lower()


def _is_protected(name: str, command: str) -> bool:
    combined = f"{name} {command}".lower()
    return any(k in combined for k in _PROTECTED_KEYWORDS)


def _snapshot_running_processes() -> Dict[str, Dict[str, Any]]:
    """Aggregate live RAM (MB) and CPU % by lowercase executable name."""
    stats: Dict[str, Dict[str, Any]] = {}
    for proc in psutil.process_iter(["name", "memory_info", "cpu_percent"]):
        try:
            nm = (proc.info.get("name") or "").lower()
            if not nm:
                continue
            mem_info = proc.info.get("memory_info")
            rss_mb = (mem_info.rss / (1024.0 * 1024.0)) if mem_info else 0.0
            cpu = float(proc.info.get("cpu_percent") or 0.0)
            entry = stats.setdefault(nm, {"ram_mb": 0.0, "cpu_percent": 0.0, "instances": 0})
            entry["ram_mb"] += rss_mb
            entry["cpu_percent"] += cpu
            entry["instances"] += 1
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return stats


def _estimate_impact(exe_name: str, name: str, ram_mb: float) -> Dict[str, Any]:
    low = f"{exe_name} {name}".lower()
    if ram_mb >= 180 or any(h in low for h in _HIGH_IMPACT_HINTS):
        return {"impact": "HIGH", "est_boot_sec": 3.5}
    if ram_mb >= 45:
        return {"impact": "MEDIUM", "est_boot_sec": 1.8}
    return {"impact": "LOW", "est_boot_sec": 0.6}


class StartupOptimizer:
    """Safe, reversible Windows Startup & Background Bloat Optimizer."""

    def __init__(self, backup_path: Optional[Path] = None) -> None:
        self.backup_path = Path(backup_path) if backup_path else _DEFAULT_BACKUP_PATH
        self._lock = threading.Lock()

    def _load_backups(self) -> Dict[str, Dict[str, Any]]:
        try:
            if self.backup_path.exists():
                data = json.loads(self.backup_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
        return {}

    def _save_backups(self, data: Dict[str, Dict[str, Any]]) -> None:
        self.backup_path.parent.mkdir(parents=True, exist_ok=True)
        self.backup_path.write_text(json.dumps(data, indent=2, ensure_ascii=True), encoding="utf-8")

    @staticmethod
    def _make_id(source: str, name: str) -> str:
        return "ST-" + hashlib.sha1(f"{source}::{name}".encode("utf-8")).hexdigest()[:10].upper()

    def scan_startup_items(self) -> Dict[str, Any]:
        """List all enabled Windows startup entries + previously disabled backed-up entries."""
        proc_map = _snapshot_running_processes()
        items: List[Dict[str, Any]] = []
        seen_ids = set()

        if os.name == "nt":
            import winreg  # type: ignore

            # 1. HKCU Run (user-editable) & HKLM Run (system-wide)
            hives = [
                ("HKCU_RUN", winreg.HKEY_CURRENT_USER, True),
                ("HKLM_RUN", winreg.HKEY_LOCAL_MACHINE, False),
            ]
            for source_tag, hive, editable in hives:
                try:
                    with winreg.OpenKey(hive, _RUN_SUBKEY, 0, winreg.KEY_READ) as key:
                        idx = 0
                        while True:
                            try:
                                val_name, val_data, _ = winreg.EnumValue(key, idx)
                                idx += 1
                            except OSError:
                                break
                            cmd = str(val_data or "")
                            exe = _extract_exe_name(cmd)
                            live = proc_map.get(exe, {"ram_mb": 0.0, "cpu_percent": 0.0, "instances": 0})
                            ram_mb = round(live["ram_mb"], 1)
                            imp = _estimate_impact(exe, val_name, ram_mb)
                            protected = _is_protected(val_name, cmd)
                            item_id = self._make_id(source_tag, val_name)
                            seen_ids.add(item_id)
                            items.append({
                                "item_id": item_id,
                                "name": val_name,
                                "source": source_tag,
                                "command": cmd[:260],
                                "executable": exe or val_name,
                                "enabled": True,
                                "running_now": live["instances"] > 0,
                                "instances": live["instances"],
                                "ram_mb": ram_mb,
                                "cpu_percent": round(live["cpu_percent"], 1),
                                "impact": imp["impact"],
                                "est_boot_sec": imp["est_boot_sec"],
                                "protected": protected,
                                "can_toggle": editable and (not protected),
                            })
                except OSError:
                    continue

            # 2. User Startup Folder
            appdata = os.environ.get("APPDATA", "")
            if appdata:
                st_dir = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
                if st_dir.exists():
                    for p in st_dir.iterdir():
                        if p.is_file() and p.name.lower() != "desktop.ini":
                            exe = p.stem.lower() + ".exe"
                            live = proc_map.get(exe, {"ram_mb": 0.0, "cpu_percent": 0.0, "instances": 0})
                            ram_mb = round(live["ram_mb"], 1)
                            imp = _estimate_impact(exe, p.name, ram_mb)
                            protected = _is_protected(p.name, str(p))
                            item_id = self._make_id("STARTUP_FOLDER", p.name)
                            seen_ids.add(item_id)
                            items.append({
                                "item_id": item_id,
                                "name": p.stem,
                                "source": "STARTUP_FOLDER",
                                "command": str(p),
                                "executable": p.name,
                                "enabled": True,
                                "running_now": live["instances"] > 0,
                                "instances": live["instances"],
                                "ram_mb": ram_mb,
                                "cpu_percent": round(live["cpu_percent"], 1),
                                "impact": imp["impact"],
                                "est_boot_sec": imp["est_boot_sec"],
                                "protected": protected,
                                "can_toggle": not protected,
                            })

        # 3. Merge backed-up (disabled by FIXMATE) items so user can 1-click Re-Enable anytime
        backups = self._load_backups()
        disabled_ram_saved = 0.0
        disabled_boot_saved = 0.0
        disabled_count = 0
        for bid, b in backups.items():
            if bid in seen_ids:
                continue
            disabled_count += 1
            disabled_ram_saved += float(b.get("ram_mb_at_disable") or 0.0)
            disabled_boot_saved += float(b.get("est_boot_sec") or 1.0)
            items.append({
                "item_id": bid,
                "name": b.get("name", bid),
                "source": b.get("source", "HKCU_RUN"),
                "command": b.get("command", ""),
                "executable": b.get("executable", ""),
                "enabled": False,
                "running_now": False,
                "instances": 0,
                "ram_mb": float(b.get("ram_mb_at_disable") or 0.0),
                "cpu_percent": 0.0,
                "impact": b.get("impact", "MEDIUM"),
                "est_boot_sec": float(b.get("est_boot_sec") or 1.0),
                "protected": False,
                "can_toggle": True,
                "disabled_at": b.get("disabled_at", ""),
            })

        # Sort: enabled HIGH impact / highest RAM first, then disabled
        impact_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        items.sort(key=lambda x: (0 if x["enabled"] else 1, impact_rank.get(x["impact"], 2), -x["ram_mb"], x["name"].lower()))

        total_live_ram = round(sum(i["ram_mb"] for i in items if i["enabled"]), 1)
        high_impact_enabled = sum(1 for i in items if i["enabled"] and i["impact"] == "HIGH" and not i["protected"])

        return {
            "scanned_at": _utc_now_iso(),
            "total_items": len(items),
            "enabled_count": sum(1 for i in items if i["enabled"]),
            "disabled_by_fixmate": disabled_count,
            "high_impact_bloat_count": high_impact_enabled,
            "total_startup_ram_mb": total_live_ram,
            "saved_ram_mb": round(disabled_ram_saved, 1),
            "saved_boot_sec": round(disabled_boot_saved, 1),
            "items": items,
        }

    def disable_item(self, item_id: str) -> Dict[str, Any]:
        """Safely back up and disable a user-level startup entry (HKCU_RUN or STARTUP_FOLDER)."""
        scan = self.scan_startup_items()
        target = next((i for i in scan["items"] if i["item_id"] == item_id), None)
        if not target:
            return {"success": False, "error": f"Startup item '{item_id}' not found."}
        if target.get("protected"):
            return {"success": False, "error": f"'{target['name']}' is protected and cannot be disabled."}
        if not target.get("enabled"):
            return {"success": True, "message": f"'{target['name']}' is already disabled."}
        if not target.get("can_toggle"):
            return {"success": False, "error": f"'{target['name']}' is a system-wide HKLM entry (read-only for safety)."}

        source = target["source"]
        with self._lock:
            backups = self._load_backups()
            backup_record = {
                "item_id": item_id,
                "name": target["name"],
                "source": source,
                "command": target["command"],
                "executable": target["executable"],
                "impact": target["impact"],
                "est_boot_sec": target["est_boot_sec"],
                "ram_mb_at_disable": target["ram_mb"],
                "disabled_at": _utc_now_iso(),
            }

            if source == "HKCU_RUN" and os.name == "nt":
                import winreg  # type: ignore

                try:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_SUBKEY, 0, winreg.KEY_SET_VALUE) as key:
                        winreg.DeleteValue(key, target["name"])
                except Exception as exc:
                    return {"success": False, "error": f"Failed to disable registry entry: {exc}"}
            elif source == "STARTUP_FOLDER":
                src_file = Path(target["command"])
                quarantine_dir = self.backup_path.parent / "startup_disabled_files"
                quarantine_dir.mkdir(parents=True, exist_ok=True)
                dst_file = quarantine_dir / src_file.name
                try:
                    shutil.move(str(src_file), str(dst_file))
                    backup_record["backup_file"] = str(dst_file)
                except Exception as exc:
                    return {"success": False, "error": f"Failed to move startup shortcut: {exc}"}
            else:
                return {"success": False, "error": f"Unsupported startup source '{source}'."}

            backups[item_id] = backup_record
            self._save_backups(backups)

        return {
            "success": True,
            "item_id": item_id,
            "message": f"Disabled '{target['name']}' (backed up safely for 1-click restore).",
        }

    def enable_item(self, item_id: str) -> Dict[str, Any]:
        """Restore a previously disabled startup item from backup."""
        with self._lock:
            backups = self._load_backups()
            rec = backups.get(item_id)
            if not rec:
                return {"success": False, "error": f"No backup found for '{item_id}'."}

            source = rec.get("source")
            if source == "HKCU_RUN" and os.name == "nt":
                import winreg  # type: ignore

                try:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_SUBKEY, 0, winreg.KEY_SET_VALUE) as key:
                        winreg.SetValueEx(key, rec["name"], 0, winreg.REG_SZ, rec["command"])
                except Exception as exc:
                    return {"success": False, "error": f"Failed to restore registry entry: {exc}"}
            elif source == "STARTUP_FOLDER":
                backup_file = Path(rec.get("backup_file", ""))
                orig_path = Path(rec.get("command", ""))
                if not backup_file.exists():
                    return {"success": False, "error": "Backed-up shortcut file no longer exists."}
                try:
                    orig_path.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(backup_file), str(orig_path))
                except Exception as exc:
                    return {"success": False, "error": f"Failed to restore shortcut: {exc}"}
            else:
                return {"success": False, "error": f"Unsupported startup source '{source}'."}

            del backups[item_id]
            self._save_backups(backups)

        return {
            "success": True,
            "item_id": item_id,
            "message": f"Re-enabled '{rec['name']}' from backup.",
        }
