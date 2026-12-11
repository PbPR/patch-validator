"""Run one agent turn on Codex (app-server) or Claude Code (`claude -p`), with a shell in `workspace`.

Both backends get the same prompt and must answer with one JSON object as their final message.
`writable=False` gives a read-only agent (Codex read-only sandbox; Claude Code allowlist of
read-only tools in dontAsk mode, everything else denied). `writable=True` gives full shell access
(Codex danger-full-access; Claude Code --dangerously-skip-permissions).
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import uuid
from pathlib import Path

# Claude Code tools a read-only agent may use without asking; anything else is denied (dontAsk).
# Allow rules are prefix matches with no flag analysis, so only commands that cannot write files
# or run programs are listed: searching goes through the built-in Grep/Glob tools (no rg --pre),
# no sed (-i, w, e), find (-exec, -delete), xxd (writes an outfile) or git grep (-O).
CLAUDE_READ_ONLY_TOOLS = [
    "Read", "Grep", "Glob",
    "Bash(grep *)", "Bash(cat *)", "Bash(head *)", "Bash(tail *)", "Bash(ls *)",
    "Bash(wc *)", "Bash(nl *)", "Bash(file *)", "Bash(od *)",
    "Bash(git diff *)", "Bash(git log *)", "Bash(git show *)", "Bash(git status*)",
]
# Deny rules win over allow rules: web access always, and the write/exec flags of allowed commands.
CLAUDE_DENIED_TOOLS = ["WebFetch", "WebSearch"]
CLAUDE_READ_ONLY_DENIED = [
    "Bash(git *--output*)", "Bash(git *--ext-diff*)", "Bash(git *--textconv*)", "Bash(git *-c *)",
    "Bash(git *-O*)", "Bash(git difftool*)", "Bash(*--pre *)", "Bash(*--pre=*)", "Bash(*-exec*)", "Bash(*--open-files-in-pager*)",
]


def run_turn(backend: str, prompt: str, workspace: Path, log_dir: Path, *, writable: bool,
             timeout: int, model: str, effort: str | None = "medium", cyber: str = "daybreak_blue",
             home: str | None = None, claude_bin: str = "claude", extra_args: list[str] | None = None) -> str:
    """Return the agent's final message text. `home` is CODEX_HOME / CLAUDE_CONFIG_DIR (None = default)."""
    return run_session_turn(backend, prompt, workspace, log_dir, writable=writable, timeout=timeout, model=model,
                            effort=effort, cyber=cyber, home=home, claude_bin=claude_bin, extra_args=extra_args)[0]


def run_session_turn(backend: str, prompt: str, workspace: Path, log_dir: Path, *, writable: bool,
                     timeout: int, model: str, effort: str | None = "medium", cyber: str = "daybreak_blue",
                     home: str | None = None, claude_bin: str = "claude", extra_args: list[str] | None = None,
                     session: str | None = None, persist: bool = False) -> tuple[str, str | None]:
    """One turn of a conversation: (final message text, session id).

    session=<id> continues that conversation (Codex thread/resume, Claude --resume); persist=True
    starts a new one that can be continued later (Codex persisted thread, Claude --session-id).
    Without either the turn is one-off (no session id returned for Claude).
    """
    log_dir.mkdir(parents=True, exist_ok=True)
    if backend == "codex":
        return _codex(prompt, workspace, log_dir, writable, timeout, model, effort, cyber, home, session)
    if backend == "claude":
        return _claude(prompt, workspace, log_dir, writable, timeout, model, effort, home, claude_bin,
                       extra_args or [], session, persist)
    raise ValueError(f"unknown agent backend: {backend!r} (expected 'codex' or 'claude')")


def _codex(prompt, workspace, log_dir, writable, timeout, model, effort, cyber, home, session=None):
    from .codex_app_server import CodexAppServer, cyber_program_value
    if home:
        os.environ["CODEX_HOME"] = os.path.expanduser(home)   # inherited by the app-server child
    with CodexAppServer(workspace, log_dir) as server:
        server.initialize()
        params = {"cwd": str(workspace), "model": model, "approvalPolicy": "never",
                  "sandbox": "danger-full-access" if writable else "read-only"}
        # Threads are persisted in CODEX_HOME, so a later process can resume this conversation.
        try:
            thread = server.call("thread/resume" if session else "thread/start",
                                 {**params, "threadId": session} if session else params)["thread"]["id"]
        except Exception as exc:
            if session:
                raise RuntimeError(f"could not resume Codex thread {session}: {exc}") from exc
            raise
        turn = server.call("turn/start", {
            "threadId": thread, "input": [{"type": "text", "text": prompt}],
            "cwd": str(workspace), "model": model, "effort": effort or "medium",
            "cyberAccessProgram": cyber_program_value(cyber),
        })["turn"]["id"]
        return server.wait_for_turn(thread, turn, timeout=timeout), thread


def claude_command(model: str, effort: str | None, writable: bool, claude_bin: str = "claude",
                   extra_args: list[str] | None = None, session: str | None = None,
                   new_session: str | None = None, allow: list[str] | None = None) -> list[str]:
    # effort None/"" = no --effort flag: Claude Code's own default (as the nogt review runs used)
    if session:
        persistence = ["--resume", session]                 # continue an earlier conversation
    elif new_session:
        persistence = ["--session-id", new_session]         # start one that can be resumed
    else:
        persistence = ["--no-session-persistence"]
    cmd = [claude_bin, "-p", "--model", model, *(["--effort", effort] if effort else []),
           "--output-format", "stream-json", "--verbose",
           *persistence, "--setting-sources", "", "--strict-mcp-config",
           "--disallowedTools", *CLAUDE_DENIED_TOOLS, *([] if writable else CLAUDE_READ_ONLY_DENIED)]
    if writable:
        cmd += ["--dangerously-skip-permissions"]
    else:
        cmd += ["--permission-mode", "dontAsk", "--allowedTools", *CLAUDE_READ_ONLY_TOOLS, *(allow or [])]
    return cmd + list(extra_args or [])


def _claude(prompt, workspace, log_dir, writable, timeout, model, effort, home, claude_bin, extra_args,
            session=None, persist=False):
    env = dict(os.environ)
    if home:
        env["CLAUDE_CONFIG_DIR"] = os.path.expanduser(home)
    env.pop("CLAUDECODE", None)            # allow running from inside a Claude Code session
    new_session = str(uuid.uuid4()) if persist and not session else None
    # A live direct-request helper (PV_ASK) is the only extra command a read-only agent may run.
    allow = [f"Bash({os.environ['PV_ASK']} *)"] if os.environ.get("PV_ASK") and not writable else []
    cmd = claude_command(model, effort, writable, claude_bin, extra_args, session, new_session, allow)
    (log_dir / "claude-command.json").write_text(json.dumps(cmd, indent=2))
    transcript = log_dir / "claude-stream.jsonl"
    if writable:      # long builds/fuzz runs: let one shell command use the whole turn budget
        env.setdefault("BASH_DEFAULT_TIMEOUT_MS", str(max(timeout, 600) * 1000))
        env.setdefault("BASH_MAX_TIMEOUT_MS", str(max(timeout, 600) * 1000))
    with open(transcript, "w") as out, open(log_dir / "claude.stderr.log", "w") as err:
        # Own session so a timeout also kills what claude's shell started (fuzzers, docker exec).
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, text=True, encoding="utf-8", cwd=workspace,
                                env=env, stdout=out, stderr=err, start_new_session=True)
        previous_sigterm = signal.getsignal(signal.SIGTERM)

        def stop_child(_signum, _frame):
            # The coordinator may expire before this turn's own timeout. Its SIGTERM
            # reaches this wrapper, but Claude is in a different process group.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            raise SystemExit(128 + signal.SIGTERM)

        signal.signal(signal.SIGTERM, stop_child)
        try:
            proc.communicate(prompt, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            # A timed-out turn may still have useful source reads in its persisted
            # conversation. Let the coordinator resume it on the next round.
            resumable = session or new_session
            suffix = f" SESSION_RESUMABLE:claude:{resumable}" if resumable else ""
            raise TimeoutError(f"claude turn exceeded {timeout}s.{suffix}") from exc
        finally:
            signal.signal(signal.SIGTERM, previous_sigterm)
    result = None
    for line in transcript.read_text(errors="replace").splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("type") == "result":
            result = event
    stderr_text = (log_dir / "claude.stderr.log").read_text(errors="replace")
    if session and (result is None or result.get("subtype") == "error_during_execution") and (
            "no conversation found" in stderr_text.lower() or not result or result.get("num_turns", 0) == 0):
        raise RuntimeError(f"could not resume Claude session {session}: {stderr_text.strip()[-200:]}")
    if result is None:
        tail = stderr_text.strip().splitlines()[-1:] or [""]
        raise RuntimeError(f"claude exited rc={proc.returncode} without a result: {tail[0][:300]}")
    if result.get("is_error") or result.get("subtype") != "success":
        raise RuntimeError(f"claude turn failed ({result.get('subtype')}): {str(result.get('result'))[:300]}")
    return result.get("result") or "", (result.get("session_id") or session or new_session) if (session or new_session) else None


def parse_json_object(raw: str) -> dict:
    """The final message must be one JSON object; tolerate a markdown fence or surrounding prose.

    Falls back to scanning for top-level JSON objects and returns the last one (the final answer
    after any draft); braces inside prose such as `struct {foo}` are skipped.
    """
    cleaned = raw.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned[3:].removeprefix("json").strip()
        cleaned = cleaned.rsplit("```", 1)[0].strip() if "```" in cleaned else cleaned
    try:
        result = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        decoder, result, idx = json.JSONDecoder(), None, raw.find("{")
        while idx >= 0:
            try:
                obj, end = decoder.raw_decode(raw, idx)
            except json.JSONDecodeError:
                idx = raw.find("{", idx + 1)
                continue
            if isinstance(obj, dict):
                result = obj
            idx = raw.find("{", end)          # continue after this object, not inside it
        if result is None:
            raise exc
    if not isinstance(result, dict):
        raise ValueError("agent response is not a JSON object")
    return result
