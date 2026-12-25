"""
FIXMATE Offline / Air-Gapped Local AI Provider (Ollama + Seamless Cloud Failover).

Implements a 3-Tier Zero-Internet Self-Healing LLM Architecture:
- Tier 1 (CLOUD): Primary Cloud LLM (Gemini 2.5 Flash / APIMaster) when online.
- Tier 2 (LOCAL_OLLAMA): Automatic on-device Ollama LLM (e.g., mistral:latest,
  llama3.2, qwen2.5, phi3) at http://127.0.0.1:11434 whenever internet is down,
  a cloud network error occurs, or the user toggles Force Offline / Air-Gapped Mode.
  Auto-starts `ollama serve` in the background if Ollama is installed locally.
- Tier 3 (AIRGAPPED_DETERMINISTIC): Local rule-based probe & remediation fallback
  handled cleanly by GeminiDecisionEngine when neither Cloud nor Ollama is available.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from providers.base_provider import BaseProvider


DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
PREFERRED_LOCAL_MODELS = (
    "qwen2.5",
    "llama3.2",
    "llama3.1",
    "mistral",
    "phi3",
    "gemma2",
    "llama3",
)
PREFERRED_VISION_MODELS = (
    "llama3.2-vision",
    "llava",
    "minicpm-v",
    "moondream",
)

NETWORK_ERROR_TOKENS = (
    "getaddrinfo failed",
    "nameresolutionerror",
    "connecterror",
    "connectionerror",
    "failed to establish a new connection",
    "max retries exceeded",
    "network is unreachable",
    "urlopen error",
    "nodename nor servname",
    "temporary failure in name resolution",
    "connection refused",
    "connection reset",
    "timed out",
    "read timed out",
)


def is_network_error(exc: Exception) -> bool:
    """Return True if an exception indicates internet/DNS/cloud unreachability."""
    msg = f"{type(exc).__name__}: {exc}".lower()
    return any(tok in msg for tok in NETWORK_ERROR_TOKENS)


def check_internet_reachable(timeout: float = 1.2) -> bool:
    """Fast TCP connectivity check to public DNS/Google API (zero external deps)."""
    for host, port in (("generativelanguage.googleapis.com", 443), ("1.1.1.1", 53)):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def find_ollama_binary() -> Optional[str]:
    """Locate the local Ollama executable on PATH or default Windows install location."""
    found = shutil.which("ollama")
    if found:
        return found
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            candidate = Path(local_app) / "Programs" / "Ollama" / "ollama.exe"
            if candidate.exists():
                return str(candidate)
    return None


def list_ollama_models(base_url: str = DEFAULT_OLLAMA_URL, timeout: float = 2.0) -> List[str]:
    """Query local Ollama /api/tags and return installed model names (empty if daemon down)."""
    url = base_url.rstrip("/") + "/api/tags"
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return [str(m.get("name")) for m in (data.get("models") or []) if m.get("name")]
    except Exception:
        return []


def list_cached_ollama_models_from_disk() -> List[str]:
    """Read locally cached Ollama models directly from ~/.ollama/models even before daemon starts."""
    manifest_root = Path.home() / ".ollama" / "models" / "manifests" / "registry.ollama.ai" / "library"
    if not manifest_root.exists():
        return []
    models: List[str] = []
    try:
        for p in manifest_root.rglob("*"):
            if p.is_file():
                models.append(f"{p.parent.name}:{p.name}")
    except Exception:
        pass
    return sorted(set(models))


def pick_best_local_model(models: List[str], *, vision: bool = False) -> str:
    """Select the highest-priority installed Ollama model."""
    if not models:
        return ""
    prefs = PREFERRED_VISION_MODELS if vision else PREFERRED_LOCAL_MODELS
    for pref in prefs:
        for m in models:
            if m.lower().startswith(pref):
                return m
    return "" if vision else models[0]


def ensure_ollama_daemon_running(base_url: str = DEFAULT_OLLAMA_URL, wait_sec: float = 8.0) -> Dict[str, Any]:
    """Ensure local Ollama HTTP daemon is running; start `ollama serve` if installed."""
    existing = list_ollama_models(base_url=base_url, timeout=1.2)
    if existing or _ollama_ping(base_url):
        return {"running": True, "started_now": False, "models": existing, "binary": find_ollama_binary() or ""}

    binary = find_ollama_binary()
    if not binary:
        return {"running": False, "started_now": False, "models": [], "binary": "", "error": "Ollama not installed."}

    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.Popen(
            [binary, "serve"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    except Exception as exc:
        return {"running": False, "started_now": False, "models": [], "binary": binary, "error": str(exc)[:180]}

    deadline = time.time() + max(2.0, wait_sec)
    while time.time() < deadline:
        if _ollama_ping(base_url):
            models = list_ollama_models(base_url=base_url, timeout=2.0)
            return {"running": True, "started_now": True, "models": models, "binary": binary}
        time.sleep(0.35)

    return {"running": False, "started_now": True, "models": [], "binary": binary, "error": "Timed out waiting for Ollama daemon."}


def _ollama_ping(base_url: str = DEFAULT_OLLAMA_URL, timeout: float = 1.0) -> bool:
    try:
        req = urllib.request.Request(base_url.rstrip("/") + "/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=timeout):
            return True
    except Exception:
        return False


class OllamaProvider(BaseProvider):
    """On-device local LLM provider backed by Ollama (zero internet required)."""

    def __init__(self, base_url: Optional[str] = None, model: str = ""):
        resolved_url = (base_url or os.environ.get("OLLAMA_BASE_URL") or DEFAULT_OLLAMA_URL).strip().rstrip("/")
        resolved_model = (model or os.environ.get("OLLAMA_MODEL") or "").strip()
        super().__init__(api_key="local-ollama", base_url=resolved_url, model=resolved_model)
        self.max_retries = 1
        self.base_backoff = 0.5

    def _resolve_model(self, *, vision: bool = False) -> str:
        st = ensure_ollama_daemon_running(self.base_url or DEFAULT_OLLAMA_URL, wait_sec=7.0)
        if not st.get("running"):
            raise ConnectionError(st.get("error") or "Local Ollama daemon is not running.")
        models = st.get("models") or []
        if not models:
            raise RuntimeError("Ollama is running, but no local models are installed (run `ollama pull llama3.2` or `ollama pull mistral`).")
        if vision:
            v_model = pick_best_local_model(models, vision=True)
            if v_model:
                return v_model
        if self.model and any(m == self.model or m.startswith(self.model + ":") for m in models):
            return self.model
        chosen = pick_best_local_model(models, vision=False)
        self.model = chosen
        return chosen

    def _call_ollama_chat(self, messages: List[Dict[str, Any]], *, model: str, timeout: float = 90.0) -> str:
        joined = " ".join(str(m.get("content") or "") for m in messages).lower()
        wants_json = "valid json" in joined or "only json" in joined or "json object" in joined or "json schema" in joined
        payload: Dict[str, Any] = {
            "model": model,
            "messages": messages,
            "stream": False,
            "keep_alive": "15m",
            "options": {"temperature": 0.15, "num_predict": 512},
        }
        if wants_json:
            payload["format"] = "json"
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/chat",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
        msg = body.get("message") or {}
        text = str(msg.get("content") or "").strip()
        if not text:
            raise ValueError("Empty response from local Ollama model.")
        return text

    def _chat_impl(self, messages: List[Dict[str, str]], **kwargs) -> str:
        model = self._resolve_model(vision=False)
        return self._call_ollama_chat(messages, model=model)

    def _vision_impl(self, image_bytes: bytes, prompt: str, mime_type: str, **kwargs) -> str:
        st = ensure_ollama_daemon_running(self.base_url or DEFAULT_OLLAMA_URL, wait_sec=7.0)
        models = st.get("models") or []
        v_model = pick_best_local_model(models, vision=True)
        if v_model and image_bytes:
            b64 = base64.b64encode(image_bytes).decode("ascii")
            return self._call_ollama_chat(
                [{"role": "user", "content": prompt, "images": [b64]}],
                model=v_model,
            )
        # Text-only local model fallback: prompt already carries live OS probes, active window & history
        model = self._resolve_model(vision=False)
        offline_note = (
            "[OFFLINE LOCAL AI MODE: Desktop screenshot image omitted for text-only local model; "
            "base your JSON decision strictly on LIVE OS DIAGNOSTIC EVIDENCE, ACTIVE FOREGROUND WINDOW, and STEP HISTORY.]\n\n"
        )
        return self._call_ollama_chat([{"role": "user", "content": offline_note + prompt}], model=model)

    def _reason_impl(self, prompt: str, **kwargs) -> str:
        return self._chat_impl([{"role": "user", "content": prompt}])

    def _plan_impl(self, prompt: str, **kwargs) -> str:
        return self._chat_impl([{"role": "user", "content": prompt}])

    def _verify_impl(self, prompt: str, **kwargs) -> str:
        return self._chat_impl([{"role": "user", "content": prompt}])


class OfflineResilientProvider(BaseProvider):
    """
    Wraps a primary Cloud LLM provider (Gemini) with automatic zero-internet failover
    to on-device Ollama (`OllamaProvider`) — plus a manual Force Offline / Air-Gapped toggle.
    """

    def __init__(self, primary: BaseProvider, local_provider: Optional[OllamaProvider] = None):
        super().__init__(api_key=primary.api_key, base_url=primary.base_url, model=primary.model)
        self.primary = primary
        self.local = local_provider or OllamaProvider()
        self.max_retries = 0  # Underlying providers already manage retries
        self._state_lock = threading.Lock()
        self.force_offline: bool = os.environ.get("FIXMATE_OFFLINE_MODE", "0").strip().lower() in ("1", "true", "yes")
        self.active_tier: str = "LOCAL_OLLAMA" if self.force_offline else "CLOUD_GEMINI"
        self.last_failover_reason: str = ""
        self.failover_count: int = 0
        self._net_cache_ts: float = 0.0
        self._net_cache_val: bool = True

    def is_internet_online(self, force_refresh: bool = False) -> bool:
        now = time.time()
        with self._state_lock:
            if not force_refresh and (now - self._net_cache_ts) < 8.0:
                return self._net_cache_val
        online = check_internet_reachable(timeout=1.1)
        with self._state_lock:
            self._net_cache_ts = time.time()
            self._net_cache_val = online
        return online

    def set_force_offline(self, enabled: bool, model: str = "") -> Dict[str, Any]:
        with self._state_lock:
            self.force_offline = bool(enabled)
            if model:
                self.local.model = model.strip()
            if self.force_offline:
                self.active_tier = "LOCAL_OLLAMA"
                self.last_failover_reason = "Manual Air-Gapped / Offline Local AI mode enabled"
            else:
                self.active_tier = "CLOUD_GEMINI"
                self.last_failover_reason = ""
        if self.force_offline:
            ensure_ollama_daemon_running(self.local.base_url or DEFAULT_OLLAMA_URL, wait_sec=5.0)
        return self.get_offline_status(force_refresh_net=True)

    def get_offline_status(self, force_refresh_net: bool = False) -> Dict[str, Any]:
        online = self.is_internet_online(force_refresh=force_refresh_net)
        ollama_bin = find_ollama_binary() or ""
        running_models = list_ollama_models(self.local.base_url or DEFAULT_OLLAMA_URL, timeout=1.0)
        ollama_running = bool(running_models) or _ollama_ping(self.local.base_url or DEFAULT_OLLAMA_URL, timeout=0.6)
        disk_models = list_cached_ollama_models_from_disk()
        all_models = sorted(set(running_models + disk_models))
        selected_local = self.local.model or pick_best_local_model(all_models, vision=False)

        with self._state_lock:
            forced = self.force_offline
            if forced or not online:
                tier = "LOCAL_OLLAMA" if (ollama_bin and all_models) else "AIRGAPPED_DETERMINISTIC"
                self.active_tier = tier
            else:
                tier = "CLOUD_GEMINI"
                self.active_tier = tier
            reason = self.last_failover_reason
            failovers = self.failover_count

        return {
            "internet_online": online,
            "force_offline": forced,
            "offline_active": bool(forced or not online),
            "active_tier": tier,
            "cloud_provider": type(self.primary).__name__,
            "cloud_model": self.primary.model,
            "ollama_installed": bool(ollama_bin),
            "ollama_binary": ollama_bin,
            "ollama_running": ollama_running,
            "ollama_url": self.local.base_url,
            "local_models": all_models,
            "selected_local_model": selected_local,
            "last_failover_reason": reason,
            "failover_count": failovers,
        }

    def _run_with_offline_failover(self, method_name: str, *args, **kwargs) -> str:
        use_local = self.force_offline or (not self.is_internet_online())
        if not use_local:
            try:
                res = getattr(self.primary, method_name)(*args, **kwargs)
                with self._state_lock:
                    self.active_tier = "CLOUD_GEMINI"
                    self.model = self.primary.model
                return res
            except Exception as exc:
                if not is_network_error(exc):
                    raise
                with self._state_lock:
                    self._net_cache_ts = time.time()
                    self._net_cache_val = False
                    self.failover_count += 1
                    self.last_failover_reason = f"Cloud unreachable ({type(exc).__name__}: {str(exc)[:100]})"
                print(f"[OfflineAI] Cloud provider unreachable ({exc}); seamlessly failing over to Local Ollama!")

        # Tier 2: Local On-Device Ollama LLM
        res = getattr(self.local, method_name)(*args, **kwargs)
        with self._state_lock:
            self.active_tier = "LOCAL_OLLAMA"
            self.model = f"ollama:{self.local.model}"
        return res

    def _chat_impl(self, messages: List[Dict[str, str]], **kwargs) -> str:
        return self._run_with_offline_failover("chat", messages, **kwargs)

    def _vision_impl(self, image_bytes: bytes, prompt: str, mime_type: str, **kwargs) -> str:
        return self._run_with_offline_failover("vision", image_bytes, prompt, mime_type, **kwargs)

    def _reason_impl(self, prompt: str, **kwargs) -> str:
        return self._run_with_offline_failover("reason", prompt, **kwargs)

    def _plan_impl(self, prompt: str, **kwargs) -> str:
        return self._run_with_offline_failover("plan", prompt, **kwargs)

    def _verify_impl(self, prompt: str, **kwargs) -> str:
        return self._run_with_offline_failover("verify", prompt, **kwargs)
