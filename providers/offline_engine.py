"""
FIXMATE Tier-3 Air-Gapped Deterministic Windows Diagnostic & Remediation Engine.

Runs 100% locally with ZERO internet AND ZERO LLM dependency whenever BOTH
Cloud AI (Gemini) and Local LLM (Ollama) are unreachable (for example, when
Wi-Fi/DNS is broken on a PC without Ollama running).

Generates strictly valid, allowlisted read-only probes and multi-hypothesis
safe Windows repair plans so FIXMATE can heal Wi-Fi, Ethernet, DNS, Bluetooth,
Audio, and Print Spooler completely offline.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List


def generate_offline_probes(user_input: str) -> Dict[str, Any]:
    """Select strictly read-only Windows PowerShell probes locally without any LLM."""
    low = (user_input or "").lower()

    if any(k in low for k in ("wi-fi", "wifi", "internet", "network", "dns", "ethernet", "offline", "no connection")):
        return {
            "is_problem_report": True,
            "probes": [
                "Get-NetAdapter | Select-Object Name,Status,InterfaceDescription",
                "Get-Service WlanSvc,Dnscache,Dhcp | Select-Object Name,Status,StartType",
                "Get-NetIPConfiguration | Select-Object InterfaceAlias,IPv4Address,DNSServer",
            ],
        }
    if any(k in low for k in ("bluetooth", "blueetooth", "blutooth", "bt ")):
        return {
            "is_problem_report": True,
            "probes": [
                "Get-PnpDevice -Class Bluetooth | Select-Object Status,FriendlyName,Problem,InstanceId",
                "Get-Service bthserv,BTAGService | Select-Object Name,Status,StartType",
            ],
        }
    if any(k in low for k in ("audio", "sound", "speaker", "microphone", "mic", "volume")):
        return {
            "is_problem_report": True,
            "probes": [
                "Get-Service Audiosrv,AudioEndpointBuilder | Select-Object Name,Status,StartType",
                "Get-PnpDevice -Class AudioEndpoint | Select-Object Status,FriendlyName,Problem,InstanceId",
            ],
        }
    if any(k in low for k in ("print", "printer", "spooler")):
        return {
            "is_problem_report": True,
            "probes": [
                "Get-Service Spooler | Select-Object Name,Status,StartType",
            ],
        }
    return {"is_problem_report": False, "probes": []}


def build_offline_plan(user_input: str, live_evidence: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Build a deterministic, evidence-backed multi-hypothesis remediation plan completely offline."""
    low = (user_input or "").lower()
    joined_out = "\n".join(str(e.get("output") or "") for e in (live_evidence or []))
    hypotheses: List[Dict[str, Any]] = []
    category = "OS Settings"
    diagnosis = f"Offline air-gapped analysis for: {user_input}"
    reasoning = "Internet and local LLM were unavailable; FIXMATE's Air-Gapped Deterministic Engine analyzed live Windows telemetry directly."

    # 1. Wi-Fi / Network / DNS offline self-healing
    if any(k in low for k in ("wi-fi", "wifi", "internet", "network", "dns", "ethernet", "offline", "no connection")):
        category = "Connectivity"
        disabled_adapters = re.findall(r"^([A-Za-z0-9 _\-\(\)]+?)\s+Disabled\b", joined_out, re.M)
        if disabled_adapters:
            adp = disabled_adapters[0].strip()
            diagnosis = f"Network adapter '{adp}' is Disabled in Windows."
            reasoning = f"Live Get-NetAdapter probe detected '{adp}' in Disabled state while running air-gapped."
            hypotheses.append({
                "id": "H1",
                "title": f"Enable Disabled Network Adapter ({adp})",
                "why_likely": f"Live probe shows '{adp}' status is Disabled.",
                "execution_type": "SAFE_FIX_COMMAND",
                "fix_command": f"Enable-NetAdapter -Name '{adp}' -Confirm:$false",
                "verify_probe": "Get-NetAdapter | Select-Object Name,Status",
                "entry_action": {"type": "NONE", "target": ""},
                "ui_goal": "",
                "when_to_abandon": "If adapter remains Down after enabling.",
            })

        for svc in ("WlanSvc", "Dnscache", "Dhcp"):
            if re.search(rf"\b{svc}\s+Stopped\b", joined_out, re.I):
                hypotheses.append({
                    "id": f"H{len(hypotheses) + 1}",
                    "title": f"Start Stopped Windows Network Service ({svc})",
                    "why_likely": f"Live Get-Service probe shows {svc} is Stopped.",
                    "execution_type": "SAFE_FIX_COMMAND",
                    "fix_command": f"Start-Service -Name '{svc}'",
                    "verify_probe": f"Get-Service {svc} | Select-Object Name,Status",
                    "entry_action": {"type": "NONE", "target": ""},
                    "ui_goal": "",
                    "when_to_abandon": f"If {svc} fails to start.",
                })

        hypotheses.append({
            "id": f"H{len(hypotheses) + 1}",
            "title": "Flush Stale DNS Resolver Cache & Renew IP Lease",
            "why_likely": "Clears stale/poisoned DNS entries and refreshes DHCP lease locally without internet.",
            "execution_type": "SAFE_FIX_COMMAND",
            "fix_command": "Clear-DnsClientCache; ipconfig /renew",
            "verify_probe": "Get-NetAdapter | Select-Object Name,Status",
            "entry_action": {"type": "NONE", "target": ""},
            "ui_goal": "",
            "when_to_abandon": "If connectivity is still down.",
        })
        hypotheses.append({
            "id": f"H{len(hypotheses) + 1}",
            "title": "Open Windows Network Status Settings",
            "why_likely": "Allows visual verification of Wi-Fi / Ethernet connection and Troubleshooter.",
            "execution_type": "GUI_SETTINGS",
            "fix_command": "",
            "verify_probe": "",
            "entry_action": {"type": "OPEN_SETTINGS_URI", "target": "ms-settings:network-status"},
            "ui_goal": "Inspect network status and connect Wi-Fi.",
            "when_to_abandon": "If user must select a Wi-Fi password manually.",
        })

    # 2. Bluetooth offline self-healing
    elif any(k in low for k in ("bluetooth", "blueetooth", "blutooth")):
        category = "Hardware & Drivers"
        m_inst = re.search(r"CM_PROB_DISABLED\s+([A-Z0-9\\&_]+)", joined_out)
        if m_inst:
            iid = m_inst.group(1).strip()
            diagnosis = f"Bluetooth PnP adapter is disabled (CM_PROB_DISABLED: {iid})."
            reasoning = f"Live Get-PnpDevice probe found disabled Bluetooth device InstanceId '{iid}'."
            hypotheses.append({
                "id": "H1",
                "title": "Enable Disabled Bluetooth Adapter",
                "why_likely": "Live PnP probe confirmed CM_PROB_DISABLED.",
                "execution_type": "SAFE_FIX_COMMAND",
                "fix_command": f"Enable-PnpDevice -InstanceId '{iid}' -Confirm:$false",
                "verify_probe": "Get-PnpDevice -Class Bluetooth | Select-Object Status,FriendlyName,Problem",
                "entry_action": {"type": "NONE", "target": ""},
                "ui_goal": "",
                "when_to_abandon": "If device stays in Error state.",
            })
        hypotheses.append({
            "id": f"H{len(hypotheses) + 1}",
            "title": "Start Bluetooth Support Services (bthserv & BTAGService)",
            "why_likely": "Ensures Windows Bluetooth stack services are active.",
            "execution_type": "SAFE_FIX_COMMAND",
            "fix_command": "Start-Service -Name 'bthserv'; Start-Service -Name 'BTAGService'",
            "verify_probe": "Get-Service bthserv,BTAGService | Select-Object Name,Status",
            "entry_action": {"type": "NONE", "target": ""},
            "ui_goal": "",
            "when_to_abandon": "If services fail to start.",
        })
        hypotheses.append({
            "id": f"H{len(hypotheses) + 1}",
            "title": "Open Windows Bluetooth Settings",
            "why_likely": "Verify Bluetooth toggle is ON.",
            "execution_type": "GUI_SETTINGS",
            "fix_command": "",
            "verify_probe": "",
            "entry_action": {"type": "OPEN_SETTINGS_URI", "target": "ms-settings:bluetooth"},
            "ui_goal": "Turn Bluetooth toggle On.",
            "when_to_abandon": "If no Bluetooth hardware is detected.",
        })

    # 3. Audio offline self-healing
    elif any(k in low for k in ("audio", "sound", "speaker", "microphone", "mic")):
        category = "Audio & Media"
        diagnosis = "Windows Audio service or audio endpoint requires recovery."
        hypotheses.append({
            "id": "H1",
            "title": "Restart Windows Audio Services",
            "why_likely": "Restarts Audiosrv and AudioEndpointBuilder deterministically.",
            "execution_type": "SAFE_FIX_COMMAND",
            "fix_command": "Restart-Service -Name 'Audiosrv'; Start-Service -Name 'AudioEndpointBuilder'",
            "verify_probe": "Get-Service Audiosrv,AudioEndpointBuilder | Select-Object Name,Status",
            "entry_action": {"type": "NONE", "target": ""},
            "ui_goal": "",
            "when_to_abandon": "If audio services remain stopped.",
        })
        hypotheses.append({
            "id": "H2",
            "title": "Open Windows Sound Settings",
            "why_likely": "Check selected output/input device and mute state.",
            "execution_type": "GUI_SETTINGS",
            "fix_command": "",
            "verify_probe": "",
            "entry_action": {"type": "OPEN_SETTINGS_URI", "target": "ms-settings:sound"},
            "ui_goal": "Verify output/input audio device is selected and unmuted.",
            "when_to_abandon": "If hardware device is unplugged.",
        })

    # 4. Printer / Spooler offline self-healing
    elif any(k in low for k in ("print", "printer", "spooler")):
        category = "Hardware & Drivers"
        diagnosis = "Windows Print Spooler service is stopped or stuck."
        hypotheses.append({
            "id": "H1",
            "title": "Start / Restart Print Spooler Service",
            "why_likely": "Restores the Windows print queue service deterministically.",
            "execution_type": "SAFE_FIX_COMMAND",
            "fix_command": "Restart-Service -Name 'Spooler'",
            "verify_probe": "Get-Service Spooler | Select-Object Name,Status",
            "entry_action": {"type": "NONE", "target": ""},
            "ui_goal": "",
            "when_to_abandon": "If Spooler fails to start.",
        })

    # 5. Generic offline fallback
    if not hypotheses:
        hypotheses.append({
            "id": "H1",
            "title": "Open Windows Settings (Offline Safe Entry)",
            "why_likely": "Opens Windows Settings locally without requiring internet.",
            "execution_type": "GUI_SETTINGS",
            "fix_command": "",
            "verify_probe": "",
            "entry_action": {"type": "OPEN_SETTINGS_URI", "target": "ms-settings:"},
            "ui_goal": user_input,
            "when_to_abandon": "If task requires cloud AI.",
        })

    first_h = hypotheses[0]
    return {
        "input_type": "PROBLEM_REPORT" if live_evidence else "DIRECT_GOAL",
        "problem_category": category,
        "understood_problem": diagnosis,
        "root_cause_reasoning": reasoning,
        "evidence_summary": f"Offline deterministic scan collected {len(live_evidence)} live Windows probe(s).",
        "confidence_score": 0.86 if live_evidence else 0.72,
        "confidence_rationale": "Air-gapped deterministic Windows diagnostic rule engine (zero internet).",
        "hypotheses": hypotheses,
        "initial_entry_action": first_h.get("entry_action") or {"type": "NONE", "target": ""},
        "freefall_compiled_goal": first_h.get("ui_goal") or first_h.get("title") or user_input,
        "verification_criteria": "Verify Windows service/adapter status returns OK / Running.",
        "live_evidence": live_evidence,
        "offline_tier": "AIRGAPPED_DETERMINISTIC",
    }
