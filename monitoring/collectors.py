"""
Error-Isolated System, Windows, Network, Application & Security-Indicator Collectors.

IMPORTANT:
- Security indicators are described as suspicious/anomalous activity, NEVER as confirmed
  malware or antivirus functionality.
- Read-only inspection only; NEVER disables or modifies Windows security protections.
"""

from __future__ import annotations

import hashlib
import os
import socket
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None

from vision_core.security.realtime_protection import check_windows_realtime_protection


def collect_system_metrics() -> Dict[str, Any]:
    if psutil is None:
        return {"available": False, "cpu_percent": 0.0, "memory_percent": 0.0, "disk_percent": 0.0}
    cpu = float(psutil.cpu_percent(interval=0.1))
    mem = psutil.virtual_memory()
    disk_root = "C:\\" if os.name == "nt" else "/"
    disk = psutil.disk_usage(disk_root)
    boot = psutil.boot_time()
    uptime_sec = max(0, int(time.time() - boot))

    top_procs: List[Dict[str, Any]] = []
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
        try:
            top_procs.append(
                {
                    "pid": p.info["pid"],
                    "name": p.info["name"] or "unknown",
                    "cpu_percent": round(float(p.info.get("cpu_percent") or 0.0), 1),
                    "memory_percent": round(float(p.info.get("memory_percent") or 0.0), 1),
                }
            )
        except Exception:
            continue
    top_procs.sort(key=lambda x: (x["cpu_percent"], x["memory_percent"]), reverse=True)

    return {
        "available": True,
        "cpu_percent": round(cpu, 1),
        "memory_percent": round(float(mem.percent), 1),
        "memory_available_gb": round(mem.available / (1024**3), 2),
        "disk_percent": round(float(disk.percent), 1),
        "disk_free_gb": round(disk.free / (1024**3), 2),
        "uptime_seconds": uptime_sec,
        "top_processes": top_procs[:5],
    }


def collect_network_metrics() -> Dict[str, Any]:
    t0 = time.monotonic()
    dns_ok = False
    online = False
    resolved_ip = ""
    try:
        resolved_ip = socket.gethostbyname("www.msftconnecttest.com")
        dns_ok = True
        online = True
    except Exception:
        # Fallback check to loopback / local network interfaces
        try:
            if psutil is not None:
                stats = psutil.net_if_stats()
                online = any(s.isup for name, s in stats.items() if "loopback" not in name.lower())
        except Exception:
            pass
    latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
    return {
        "online": online,
        "dns_ok": dns_ok,
        "latency_ms": latency_ms,
        "resolved_ip": resolved_ip,
    }


def collect_windows_health() -> Dict[str, Any]:
    """Read-only check of key Windows service health."""
    if os.name != "nt":
        return {"available": False, "stopped_services": []}
    key_services = ["EventLog", "Dnscache", "BFE", "mpssvc"]
    stopped: List[str] = []
    if psutil is not None:
        for svc_name in key_services:
            try:
                svc = psutil.win_service_get(svc_name)
                if svc.status().lower() != "running":
                    stopped.append(svc_name)
            except Exception:
                continue
    return {"available": True, "checked_services": key_services, "stopped_services": stopped}


def collect_security_indicators(monitored_files: List[Path] | None = None) -> Dict[str, Any]:
    """
    Collect non-intrusive security-related indicators:
    - Windows Defender Real-Time Protection status (read-only)
    - File SHA-256 baseline hashes for monitored FIXMATE core files
    """
    rt = check_windows_realtime_protection()
    file_hashes: Dict[str, str] = {}
    for p in (monitored_files or []):
        try:
            if p.exists() and p.is_file():
                file_hashes[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()[:16]
        except Exception:
            continue
    return {
        "defender_realtime_enabled": bool(rt.get("realtime_protection_enabled", False)),
        "defender_antivirus_enabled": bool(rt.get("antivirus_enabled", False)),
        "monitored_file_hashes": file_hashes,
        "disclaimer": "Security indicators reflect observed system state and anomalies, not antivirus malware verdicts.",
    }


def evaluate_anomalies(
    *,
    system: Dict[str, Any],
    network: Dict[str, Any],
    windows: Dict[str, Any],
    security: Dict[str, Any],
    cpu_warn: float = 90.0,
    ram_warn: float = 90.0,
    disk_warn: float = 90.0,
) -> List[Dict[str, Any]]:
    """Evidence-based anomaly evaluator (avoids classifying minor spikes as critical)."""
    findings: List[Dict[str, Any]] = []

    if system.get("cpu_percent", 0) >= cpu_warn:
        findings.append(
            {
                "source": "system_collector",
                "component": "CPU",
                "category": "PERFORMANCE",
                "severity": "WARNING" if system["cpu_percent"] < 97 else "HIGH",
                "dedup_key": "system:high_cpu",
                "title": f"High CPU utilization ({system['cpu_percent']}%)",
                "description": f"Sustained CPU usage at {system['cpu_percent']}%.",
                "evidence": {"cpu_percent": system["cpu_percent"], "top_processes": system.get("top_processes", [])[:3]},
            }
        )

    if system.get("memory_percent", 0) >= ram_warn:
        findings.append(
            {
                "source": "system_collector",
                "component": "Memory",
                "category": "PERFORMANCE",
                "severity": "WARNING" if system["memory_percent"] < 96 else "HIGH",
                "dedup_key": "system:high_memory",
                "title": f"High Memory utilization ({system['memory_percent']}%)",
                "description": f"Available RAM dropped to {system.get('memory_available_gb')} GB.",
                "evidence": {"memory_percent": system["memory_percent"], "available_gb": system.get("memory_available_gb")},
            }
        )

    if system.get("disk_percent", 0) >= disk_warn:
        findings.append(
            {
                "source": "system_collector",
                "component": "Disk",
                "category": "STORAGE",
                "severity": "HIGH" if system["disk_percent"] >= 95 else "WARNING",
                "dedup_key": "system:low_disk",
                "title": f"Low Disk Space ({system['disk_percent']}% used)",
                "description": f"Only {system.get('disk_free_gb')} GB free remaining on system drive.",
                "evidence": {"disk_percent": system["disk_percent"], "free_gb": system.get("disk_free_gb")},
            }
        )

    if not network.get("online", True) or not network.get("dns_ok", True):
        findings.append(
            {
                "source": "network_collector",
                "component": "Network/DNS",
                "category": "NETWORK",
                "severity": "HIGH" if not network.get("online") else "WARNING",
                "dedup_key": "network:connectivity_or_dns",
                "title": "Network or DNS resolution issue detected",
                "description": f"Online={network.get('online')}, DNS={network.get('dns_ok')}.",
                "evidence": network,
            }
        )

    if windows.get("stopped_services"):
        findings.append(
            {
                "source": "windows_collector",
                "component": "Windows Services",
                "category": "WINDOWS",
                "severity": "HIGH",
                "dedup_key": f"windows:stopped_services:{','.join(sorted(windows['stopped_services']))}",
                "title": f"Core Windows service(s) stopped: {', '.join(windows['stopped_services'])}",
                "description": "One or more core Windows services are not running.",
                "evidence": windows,
            }
        )

    if not security.get("defender_realtime_enabled", True):
        findings.append(
            {
                "source": "security_collector",
                "component": "Windows Security",
                "category": "SECURITY",
                "severity": "CRITICAL",
                "dedup_key": "security:defender_realtime_off",
                "title": "Windows Security Real-Time Protection is OFF",
                "description": "Detected suspicious security posture: Windows Defender Real-Time Protection is disabled.",
                "evidence": security,
            }
        )

    return findings
