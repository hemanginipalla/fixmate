"""
FIXMATE Live "Who's Eating My Disk & RAM?" Visual Treemap + Safe Cleanup.

SECURITY INVARIANT (Zero-Trust Personal Folder Protection):
- NEVER scans or deletes anything inside Documents, Desktop, Pictures, Videos,
  Downloads, OneDrive, .ssh, or browser credentials/cookies/bookmarks/history.
- ONLY targets explicitly allowlisted, strictly regenerable cache/temp buckets:
  1. User Temp (%TEMP%)
  2. Windows Temp (C:\\Windows\\Temp)
  3. Browser Cache / Code Cache folders ONLY (never Login Data / Cookies / Bookmarks)
  4. Developer Package Caches (pip cache, npm cache)
  5. Local CrashDumps (%LOCALAPPDATA%\\CrashDumps)
  6. Windows Recycle Bin (via Win32 SHQueryRecycleBinW / SHEmptyRecycleBinW)
"""

from __future__ import annotations

import ctypes
import os
import shutil
import tempfile
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import psutil


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _measure_dir_bounded(root: Path, max_files: int = 8000) -> Tuple[int, int]:
    """Fast, bounded directory size + file count walk (never hangs on huge trees)."""
    if not root.exists() or not root.is_dir():
        return 0, 0
    total_bytes = 0
    file_count = 0
    stack = [root]
    while stack and file_count < max_files:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if file_count >= max_files:
                        break
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            total_bytes += entry.stat(follow_symlinks=False).st_size
                            file_count += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return total_bytes, file_count


def _query_recycle_bin() -> Tuple[int, int]:
    """Query Windows Recycle Bin size and item count via SHQueryRecycleBinW."""
    if os.name != "nt":
        return 0, 0
    try:
        class SHQUERYRBINFO(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("i64Size", ctypes.c_longlong),
                ("i64NumItems", ctypes.c_longlong),
            ]

        info = SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(SHQUERYRBINFO)
        hr = ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
        if hr == 0:
            return max(0, int(info.i64Size)), max(0, int(info.i64NumItems))
    except Exception:
        pass
    return 0, 0


def _empty_recycle_bin() -> Tuple[bool, str]:
    if os.name != "nt":
        return False, "Windows required."
    try:
        SHERB_NOCONFIRMATION = 0x00000001
        SHERB_NOPROGRESSUI = 0x00000002
        SHERB_NOSOUND = 0x00000004
        hr = ctypes.windll.shell32.SHEmptyRecycleBinW(
            None, None, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND
        )
        # 0 = S_OK, -2147418113 (0x8000FFFF) often returned when bin is already empty
        if hr in (0, -2147418113):
            return True, "Recycle Bin emptied safely."
        return False, f"SHEmptyRecycleBinW returned code {hr}."
    except Exception as exc:
        return False, str(exc)[:180]


def _get_safe_bucket_definitions() -> Dict[str, Dict[str, Any]]:
    """Return strictly allowlisted, regenerable cleanup buckets (zero personal data)."""
    local_app = Path(os.environ.get("LOCALAPPDATA", "")) if os.environ.get("LOCALAPPDATA") else None
    roaming_app = Path(os.environ.get("APPDATA", "")) if os.environ.get("APPDATA") else None
    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))

    browser_cache_paths: List[Path] = []
    if local_app:
        candidates = [
            local_app / "Google" / "Chrome" / "User Data" / "Default" / "Cache",
            local_app / "Google" / "Chrome" / "User Data" / "Default" / "Code Cache",
            local_app / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache",
            local_app / "Microsoft" / "Edge" / "User Data" / "Default" / "Code Cache",
            local_app / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Cache",
        ]
        browser_cache_paths = [p for p in candidates if p.exists()]

    dev_cache_paths: List[Path] = []
    if local_app:
        for p in (local_app / "pip" / "Cache", local_app / "npm-cache"):
            if p.exists():
                dev_cache_paths.append(p)
    if roaming_app and (roaming_app / "npm-cache").exists():
        dev_cache_paths.append(roaming_app / "npm-cache")

    crash_paths = [local_app / "CrashDumps"] if (local_app and (local_app / "CrashDumps").exists()) else []

    return {
        "user_temp": {
            "id": "user_temp",
            "label": "User Temporary Files (%TEMP%)",
            "category": "Temp",
            "safe_note": "Regenerable app scratch files. Locked in-use files are automatically skipped.",
            "paths": [Path(tempfile.gettempdir())],
        },
        "windows_temp": {
            "id": "windows_temp",
            "label": "Windows System Temp",
            "category": "Temp",
            "safe_note": "OS temporary install/update scratch files.",
            "paths": [sys_root / "Temp"],
        },
        "browser_cache": {
            "id": "browser_cache",
            "label": "Browser Media & Code Caches",
            "category": "Cache",
            "safe_note": "Cache folders ONLY — passwords, cookies, history & bookmarks are never touched.",
            "paths": browser_cache_paths,
        },
        "dev_caches": {
            "id": "dev_caches",
            "label": "Developer Caches (pip / npm)",
            "category": "Dev Cache",
            "safe_note": "Downloaded wheel/package archives; re-downloaded automatically when needed.",
            "paths": dev_cache_paths,
        },
        "crash_dumps": {
            "id": "crash_dumps",
            "label": "Local App Crash Dumps",
            "category": "Diagnostics",
            "safe_note": "Old user-mode .dmp crash snapshots in LocalAppData\\CrashDumps.",
            "paths": crash_paths,
        },
        "recycle_bin": {
            "id": "recycle_bin",
            "label": "Windows Recycle Bin",
            "category": "Trash",
            "safe_note": "Files you already deleted into the Recycle Bin.",
            "paths": [],
            "is_recycle_bin": True,
        },
    }


def get_ram_treemap(top_n: int = 12) -> Dict[str, Any]:
    """Aggregate live RAM usage by application name for proportional visual treemap rendering."""
    vm = psutil.virtual_memory()
    total_mb = round(vm.total / (1024.0 * 1024.0), 1)
    used_mb = round(vm.used / (1024.0 * 1024.0), 1)

    grouped: Dict[str, Dict[str, Any]] = {}
    for proc in psutil.process_iter(["name", "memory_info", "cpu_percent"]):
        try:
            name = (proc.info.get("name") or "Unknown").strip()
            mem_info = proc.info.get("memory_info")
            rss_mb = (mem_info.rss / (1024.0 * 1024.0)) if mem_info else 0.0
            if rss_mb < 1.0:
                continue
            item = grouped.setdefault(name, {"name": name, "ram_mb": 0.0, "processes": 0, "cpu_percent": 0.0})
            item["ram_mb"] += rss_mb
            item["processes"] += 1
            item["cpu_percent"] += float(proc.info.get("cpu_percent") or 0.0)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    top = sorted(grouped.values(), key=lambda x: x["ram_mb"], reverse=True)[: max(1, int(top_n))]
    for t in top:
        t["ram_mb"] = round(t["ram_mb"], 1)
        t["ram_gb"] = round(t["ram_mb"] / 1024.0, 2)
        t["percent_of_total"] = round((t["ram_mb"] / total_mb) * 100.0, 1) if total_mb > 0 else 0.0
        t["cpu_percent"] = round(t["cpu_percent"], 1)

    return {
        "total_gb": round(vm.total / (1024.0 ** 3), 2),
        "used_gb": round(vm.used / (1024.0 ** 3), 2),
        "available_gb": round(vm.available / (1024.0 ** 3), 2),
        "used_percent": round(vm.percent, 1),
        "top_apps": top,
    }


def analyze_storage_and_ram() -> Dict[str, Any]:
    """Return full live RAM treemap + Disk overview + Safe Reclaimable Disk Buckets."""
    ram = get_ram_treemap(top_n=12)

    drive_root = os.environ.get("SystemDrive", "C:") + "\\" if os.name == "nt" else "/"
    try:
        du = psutil.disk_usage(drive_root)
        disk_info = {
            "drive": drive_root,
            "total_gb": round(du.total / (1024.0 ** 3), 2),
            "used_gb": round(du.used / (1024.0 ** 3), 2),
            "free_gb": round(du.free / (1024.0 ** 3), 2),
            "used_percent": round(du.percent, 1),
        }
    except Exception:
        disk_info = {"drive": drive_root, "total_gb": 0, "used_gb": 0, "free_gb": 0, "used_percent": 0}

    defs = _get_safe_bucket_definitions()
    buckets: List[Dict[str, Any]] = []
    total_reclaimable_bytes = 0

    for bid, meta in defs.items():
        if meta.get("is_recycle_bin"):
            b_bytes, f_cnt = _query_recycle_bin()
        else:
            b_bytes = 0
            f_cnt = 0
            for p in meta["paths"]:
                sz, cnt = _measure_dir_bounded(p)
                b_bytes += sz
                f_cnt += cnt

        total_reclaimable_bytes += b_bytes
        buckets.append({
            "id": bid,
            "label": meta["label"],
            "category": meta["category"],
            "safe_note": meta["safe_note"],
            "size_bytes": b_bytes,
            "size_mb": round(b_bytes / (1024.0 * 1024.0), 1),
            "size_gb": round(b_bytes / (1024.0 ** 3), 2),
            "file_count": f_cnt,
            "paths": [str(p) for p in meta["paths"]],
        })

    buckets.sort(key=lambda b: b["size_bytes"], reverse=True)

    return {
        "scanned_at": _utc_now_iso(),
        "ram": ram,
        "disk": disk_info,
        "reclaimable_total_mb": round(total_reclaimable_bytes / (1024.0 * 1024.0), 1),
        "reclaimable_total_gb": round(total_reclaimable_bytes / (1024.0 ** 3), 2),
        "buckets": buckets,
    }


def clean_safe_bucket(bucket_id: str) -> Dict[str, Any]:
    """Safely clean ONE allowlisted reclaimable bucket (never touches personal files; skips locked files)."""
    defs = _get_safe_bucket_definitions()
    meta = defs.get(bucket_id)
    if not meta:
        return {"success": False, "error": f"Bucket '{bucket_id}' is not in the safe cleanup allowlist."}

    if meta.get("is_recycle_bin"):
        before_bytes, before_cnt = _query_recycle_bin()
        ok, msg = _empty_recycle_bin()
        after_bytes, _ = _query_recycle_bin()
        freed_bytes = max(0, before_bytes - after_bytes)
        return {
            "success": ok,
            "bucket_id": bucket_id,
            "label": meta["label"],
            "freed_mb": round(freed_bytes / (1024.0 * 1024.0), 2),
            "files_deleted": before_cnt if ok else 0,
            "files_skipped": 0,
            "message": msg,
        }

    freed_bytes = 0
    files_deleted = 0
    files_skipped = 0

    for root in meta["paths"]:
        if not root.exists() or not root.is_dir():
            continue
        for entry in list(root.iterdir()):
            try:
                if entry.is_symlink():
                    continue
                if entry.is_file():
                    sz = entry.stat().st_size
                    entry.unlink()
                    freed_bytes += sz
                    files_deleted += 1
                elif entry.is_dir():
                    sz, cnt = _measure_dir_bounded(entry, max_files=2000)
                    shutil.rmtree(entry, ignore_errors=False)
                    freed_bytes += sz
                    files_deleted += max(1, cnt)
            except (PermissionError, OSError):
                files_skipped += 1
                continue

    freed_mb = round(freed_bytes / (1024.0 * 1024.0), 2)
    return {
        "success": True,
        "bucket_id": bucket_id,
        "label": meta["label"],
        "freed_mb": freed_mb,
        "files_deleted": files_deleted,
        "files_skipped": files_skipped,
        "message": f"Cleaned {meta['label']}: freed {freed_mb} MB ({files_deleted} item(s) removed, {files_skipped} locked/in-use skipped).",
    }
