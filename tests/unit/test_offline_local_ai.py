"""Unit tests for FIXMATE Offline / Air-Gapped Local AI Mode (Ollama + Tier-3 Deterministic Engine)."""

from __future__ import annotations

from providers.base_provider import BaseProvider
from providers.offline_engine import build_offline_plan, generate_offline_probes
from providers.ollama_provider import (
    OfflineResilientProvider,
    is_network_error,
    pick_best_local_model,
)


class _FailingCloudProvider(BaseProvider):
    def __init__(self):
        super().__init__(api_key="test", model="gemini-2.5-flash")
        self.max_retries = 0

    def _chat_impl(self, messages, **kwargs):
        raise ConnectionError("ConnectError: [Errno 11001] getaddrinfo failed (generativelanguage.googleapis.com)")

    def _vision_impl(self, image_bytes, prompt, mime_type, **kwargs):
        raise ConnectionError("getaddrinfo failed")

    def _reason_impl(self, prompt, **kwargs):
        raise ConnectionError("getaddrinfo failed")

    def _plan_impl(self, prompt, **kwargs):
        raise ConnectionError("getaddrinfo failed")

    def _verify_impl(self, prompt, **kwargs):
        raise ConnectionError("getaddrinfo failed")


class _StubLocalOllama(BaseProvider):
    def __init__(self):
        super().__init__(api_key="local-ollama", base_url="http://127.0.0.1:11434", model="mistral:latest")
        self.max_retries = 0
        self.calls = 0

    def _chat_impl(self, messages, **kwargs):
        self.calls += 1
        return '{"ok": true, "source": "local_ollama"}'

    def _vision_impl(self, image_bytes, prompt, mime_type, **kwargs):
        self.calls += 1
        return '{"decision": "DONE", "reason": "Verified locally"}'

    def _reason_impl(self, prompt, **kwargs):
        return self._chat_impl([{"role": "user", "content": prompt}])

    def _plan_impl(self, prompt, **kwargs):
        return self._chat_impl([{"role": "user", "content": prompt}])

    def _verify_impl(self, prompt, **kwargs):
        return self._chat_impl([{"role": "user", "content": prompt}])


def test_network_error_detection_and_model_ranking():
    assert is_network_error(ConnectionError("[Errno 11001] getaddrinfo failed")) is True
    assert is_network_error(ValueError("invalid json syntax")) is False
    assert pick_best_local_model(["gemma2:2b", "mistral:latest", "llama3.2:latest"]) == "llama3.2:latest"
    assert pick_best_local_model(["mistral:latest"]) == "mistral:latest"
    assert pick_best_local_model(["mistral:latest", "llava:latest"], vision=True) == "llava:latest"


def test_offline_resilient_provider_automatic_failover_and_force_mode():
    cloud = _FailingCloudProvider()
    local = _StubLocalOllama()
    resilient = OfflineResilientProvider(primary=cloud, local_provider=local)
    resilient._net_cache_ts = 9999999999.0
    resilient._net_cache_val = True  # Pretend online so it attempts cloud first, hits getaddrinfo, and auto-fails over

    out = resilient.chat([{"role": "user", "content": "Wi-Fi is broken"}])
    assert "local_ollama" in out
    assert local.calls == 1
    assert resilient.active_tier == "LOCAL_OLLAMA"
    assert resilient.failover_count == 1

    # Vision also seamlessly falls back
    v_out = resilient.vision(b"fake-png", "decide next step")
    assert "DONE" in v_out
    assert local.calls == 2


def test_airgapped_tier3_deterministic_wifi_and_bluetooth_plans():
    p_wifi = generate_offline_probes("My Wi-Fi is disconnected and DNS is failing")
    assert p_wifi["is_problem_report"] is True
    assert any("Get-NetAdapter" in c for c in p_wifi["probes"])

    wifi_plan = build_offline_plan(
        "Wi-Fi is not working",
        [
            {"command": "Get-NetAdapter", "ok": True, "output": "Wi-Fi  Disabled  Intel Wireless\nEthernet  Up"},
            {"command": "Get-Service WlanSvc", "ok": True, "output": "WlanSvc Stopped Manual"},
        ],
    )
    assert wifi_plan["offline_tier"] == "AIRGAPPED_DETERMINISTIC"
    assert wifi_plan["hypotheses"][0]["fix_command"] == "Enable-NetAdapter -Name 'Wi-Fi' -Confirm:$false"
    assert any("Start-Service -Name 'WlanSvc'" in h.get("fix_command", "") for h in wifi_plan["hypotheses"])

    bt_plan = build_offline_plan(
        "Bluetooth icon missing",
        [{"command": "Get-PnpDevice -Class Bluetooth", "ok": True, "output": "Error Realtek CM_PROB_DISABLED USB\\VID_0BDA&PID_4853\\001"}],
    )
    assert bt_plan["hypotheses"][0]["fix_command"].startswith("Enable-PnpDevice -InstanceId 'USB\\VID_0BDA&PID_4853\\001'")


def test_offline_status_api_endpoint():
    import app as app_module

    c = app_module.app.test_client()
    r = c.get("/api/ai/offline/status")
    assert r.status_code == 200
    body = r.get_json()
    assert body["success"] is True
    assert body["active_tier"] in ("CLOUD_GEMINI", "LOCAL_OLLAMA", "AIRGAPPED_DETERMINISTIC")
    assert isinstance(body["local_models"], list)
