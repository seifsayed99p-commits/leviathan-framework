from __future__ import annotations
import json, logging, threading, time
from pathlib import Path
from typing import Any
logger = logging.getLogger("forge.frida_bridge")

class FridaBridge:
    def __init__(self, package: str = "com.example.app", script_path: Path = Path(__file__).parent / "frida_hooks.js", refresh_interval: float = 45.0, spawn_if_missing: bool = True) -> None:
        self._pkg = package
        self._script_src = script_path.read_text(encoding="utf-8")
        self._refresh_interval = refresh_interval
        self._spawn = spawn_if_missing
        self._headers: dict[str, str] = {}
        self._lock = threading.Lock()
        self._last_refresh = 0.0
        self._session = None
        self._script = None

    def attach(self) -> None:
        import frida
        try: device = frida.get_usb_device(timeout=10)
        except frida.InvalidArgumentError: device = frida.get_local_device()
        try:
            self._session = device.attach(self._pkg)
            logger.info("frida_attached package=%s", self._pkg)
        except frida.ProcessNotFoundError:
            if not self._spawn: raise
            pid = device.spawn([self._pkg])
            self._session = device.attach(pid)
            device.resume(pid)
            time.sleep(1.5)
            logger.info("frida_spawned pid=%d package=%s", pid, self._pkg)
        self._script = self._session.create_script(self._script_src)
        self._script.on("message", self._on_msg)
        self._script.load()
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if self._script.exports_sync.is_ready(): break
            time.sleep(0.5)
        self._do_refresh()

    def _on_msg(self, message: dict, data: Any) -> None:
        if message.get("type") == "error": logger.error("frida_js_error description=%s", message.get("description", "?"))

    def _do_refresh(self) -> None:
        if self._script is None: return
        try:
            raw = self._script.exports_sync.get_headers()
            fresh = json.loads(raw)
            if fresh:
                with self._lock: self._headers.update(fresh)
                self._last_refresh = time.monotonic()
        except Exception as exc: logger.warning("frida_refresh_failed reason=%s", type(exc).__name__)

    def get_headers(self, force: bool = False) -> dict[str, str]:
        if force or (time.monotonic() - self._last_refresh > self._refresh_interval): self._do_refresh()
        with self._lock: return dict(self._headers)

    def force_on_auth_failure(self) -> None:
        if self._script is not None:
            try: self._script.exports_sync.clear_headers()
            except Exception: pass
        self._last_refresh = 0.0
        time.sleep(2.0)
        self._do_refresh()

    def detach(self) -> None:
        if self._session is not None:
            try: self._session.detach()
            except Exception: pass
            self._session = None
        logger.info("frida_detached")
