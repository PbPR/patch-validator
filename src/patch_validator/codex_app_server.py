"""Small JSONL client for the Codex app-server protocol."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any


def cyber_program_value(program: str) -> str:
    """Translate the CLI spelling to the app-server protocol enum."""
    return {
        "standard": "standard",
        "daybreak_blue": "daybreakBlue",
        "daybreak_red": "daybreakRed",
    }[program]


class CodexAppServer:
    def __init__(self, cwd: Path, log_dir: Path):
        self.log_dir = log_dir
        self.process = subprocess.Popen(
            ["codex", "app-server", "--stdio"], cwd=cwd,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1,
        )
        self.events: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self.next_id = 1
        self.pending: dict[int, dict[str, Any]] = {}
        self.notifications: deque[dict[str, Any]] = deque()
        self.transcript = (log_dir / "app-server.jsonl").open("a")
        self.stderr = (log_dir / "app-server.stderr.log").open("a")
        self.stdout_thread = threading.Thread(target=self._read_stdout, daemon=True)
        self.stderr_thread = threading.Thread(target=self._read_stderr, daemon=True)
        self.stdout_thread.start()
        self.stderr_thread.start()

    def _read_stdout(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            self.transcript.write(line)
            self.transcript.flush()
            try:
                self.events.put(json.loads(line))
            except json.JSONDecodeError:
                self.events.put({"method": "invalid/json", "params": {"line": line}})
        self.events.put(None)

    def _read_stderr(self) -> None:
        assert self.process.stderr is not None
        for line in self.process.stderr:
            self.stderr.write(line)
            self.stderr.flush()

    def _send(self, message: dict[str, Any]) -> None:
        assert self.process.stdin is not None
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def _next(self, timeout: float) -> dict[str, Any]:
        try:
            event = self.events.get(timeout=timeout)
        except queue.Empty as exc:
            raise RuntimeError("Timed out waiting for Codex app-server") from exc
        if event is None:
            raise RuntimeError(
                f"Codex app-server exited ({self.process.poll()}); "
                f"inspect {self.log_dir / 'app-server.stderr.log'}"
            )
        # Server-initiated requests need a response. Never approve operations
        # that the unattended runner cannot review.
        if "id" in event and "method" in event:
            self._send({"id": event["id"], "error": {
                "code": -32601, "message": "Patch Validator does not handle interactive requests"
            }})
        return event

    def call(self, method: str, params: dict[str, Any], timeout: float = 60) -> Any:
        request_id = self.next_id
        self.next_id += 1
        self._send({"id": request_id, "method": method, "params": params})
        deadline = time.monotonic() + timeout
        while True:
            if time.monotonic() >= deadline:
                raise RuntimeError(f"Timed out waiting for Codex {method}")
            event = self.pending.pop(request_id, None)
            if event is None:
                event = self._next(max(0.01, deadline - time.monotonic()))
            if event.get("id") == request_id and "method" not in event:
                if "error" in event:
                    raise RuntimeError(f"Codex {method} failed: {event['error']}")
                return event.get("result")
            if isinstance(event.get("id"), int) and "method" not in event:
                self.pending[event["id"]] = event
            elif "method" in event and "id" not in event:
                self.notifications.append(event)

    def initialize(self) -> None:
        self.call("initialize", {
            "clientInfo": {"name": "patch_validator", "title": "Patch Validator", "version": "0.1.0"},
            "capabilities": {"experimentalApi": True},
        })
        self._send({"method": "initialized", "params": {}})

    def wait_for_turn(self, thread_id: str, turn_id: str, timeout: float = 3600) -> str:
        deadline = time.monotonic() + timeout
        messages: list[str] = []
        while True:
            if time.monotonic() >= deadline:
                raise RuntimeError(f"Timed out waiting for Codex turn {turn_id}")
            event = (
                self.notifications.popleft() if self.notifications else
                self._next(max(0.01, deadline - time.monotonic()))
            )
            method = event.get("method")
            params = event.get("params") or {}
            if params.get("threadId") != thread_id:
                continue
            if method == "item/completed":
                item = params.get("item") or {}
                if item.get("type") == "agentMessage":
                    messages.append(item.get("text", ""))
            elif method == "turn/completed" and params.get("turn", {}).get("id") == turn_id:
                status = params["turn"].get("status")
                if status != "completed":
                    raise RuntimeError(f"Codex turn ended with status {status}; inspect app-server.jsonl")
                return messages[-1] if messages else ""
            elif method == "error":
                raise RuntimeError(f"Codex app-server error: {params}")

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.stdout_thread.join(timeout=5)
        self.stderr_thread.join(timeout=5)
        self.transcript.close()
        self.stderr.close()

    def __enter__(self) -> CodexAppServer:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
