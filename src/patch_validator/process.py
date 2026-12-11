"""Trusted operator commands; no shell interpolation, with process-group timeouts."""
from __future__ import annotations

import os
import signal
import subprocess
import tempfile
import threading
import time
from contextvars import ContextVar
from functools import wraps
from pathlib import Path

_current_deadline: ContextVar["ProcessDeadline | None"] = ContextVar("process_deadline", default=None)


class ProcessDeadline:
    """Track one run's child processes; stop agents on a finding or all at the deadline."""

    def __init__(self, deadline: float | None):
        self.deadline = deadline
        self.expired = False
        self.agents_stopped = False
        self._lock = threading.Lock()
        self._processes: dict[subprocess.Popen, str] = {}
        self._timer = (threading.Timer(max(0, deadline - time.monotonic()), self.stop)
                       if deadline is not None else None)

    def __enter__(self):
        self._token = _current_deadline.set(self)
        if self._timer is not None:
            self._timer.start()
        return self

    def __exit__(self, *_):
        if self._timer is not None:
            self._timer.cancel()
        _current_deadline.reset(self._token)

    def wrap(self, callback):
        @wraps(callback)
        def bound(*args, **kwargs):
            token = _current_deadline.set(self)
            try:
                return callback(*args, **kwargs)
            finally:
                _current_deadline.reset(token)
        return bound

    def register(self, proc: subprocess.Popen, category: str):
        with self._lock:
            if not self.expired and not (category == "agent" and self.agents_stopped):
                self._processes[proc] = category
                return
        self._kill(proc)

    def unregister(self, proc: subprocess.Popen):
        with self._lock:
            self._processes.pop(proc, None)

    @staticmethod
    def _kill(proc: subprocess.Popen):
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    @classmethod
    def _terminate(cls, processes: list[subprocess.Popen]):
        for proc in processes:
            cls._kill(proc)
        # Wrappers get a short chance to clean up separate child sessions.
        grace_deadline = time.monotonic() + 5
        for proc in processes:
            try:
                proc.wait(timeout=max(0, grace_deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def stop_agents(self):
        """A confirmed finding makes active and future model turns unnecessary."""
        with self._lock:
            self.agents_stopped = True
            processes = [proc for proc, category in self._processes.items() if category == "agent"]
        self._terminate(processes)

    def stop(self):
        with self._lock:
            self.expired = True
            processes = list(self._processes)
        self._terminate(processes)


def execute(argv: list[str], *, cwd: Path, timeout: float,
            stdin: str | None = None, env: dict[str, str] | None = None,
            category: str = "command") -> dict:
    scope = _current_deadline.get()
    if scope is not None:
        if scope.expired:
            raise TimeoutError("time budget exhausted before command started")
        if category == "agent" and scope.agents_stopped:
            raise RuntimeError("agent turns stopped after confirmed crash")
        if scope.deadline is not None:
            timeout = min(timeout, scope.deadline - time.monotonic())
            if timeout <= 0:
                raise TimeoutError("time budget exhausted before command started")
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        proc = subprocess.Popen(argv, cwd=cwd, env=env, start_new_session=True,
                                stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                                stdout=stdout, stderr=stderr)
        if scope is not None:
            scope.register(proc, category)
        timed_out = False
        try:
            proc.communicate(None if stdin is None else stdin.encode(), timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            # Give wrappers a chance to stop children in their own process groups.
            # llm_agent uses this to stop Claude Code, which starts a separate session.
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.communicate()
        finally:
            if scope is not None:
                scope.unregister(proc)
        if scope is not None and scope.expired:
            timed_out = True
        def read(handle):
            size = handle.tell()
            handle.seek(max(0, size - 131072))
            return handle.read().decode(errors="replace"), size > 131072
        out, out_cut = read(stdout)
        err, err_cut = read(stderr)
        return {"command": argv, "returncode": proc.returncode, "timed_out": timed_out,
                "stdout": out, "stderr": err, "output_truncated": out_cut or err_cut}

