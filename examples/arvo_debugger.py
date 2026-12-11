"""Run one NLIP debugger turn inside the case's ARVO image.

The container is short lived. Claude's session files live in a per-attempt host
directory so a later debugger turn can resume without a second independent agent.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import shlex
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from patch_validator.llm_backends import parse_json_object  # noqa: E402


def container_task(request: dict, project: str, run_dir: Path) -> dict:
    """Replace host-only paths with paths visible to the debugger container."""
    task = dict(request["task"])
    case = dict(task.get("case") or {})
    case["patched_source_dir"] = f"/src/{project}"
    task["case"] = case
    task["debugger_workspace"] = f"/src/{project}"
    for item in task.get("inputs", []):
        host_path = Path(item["path"]).resolve()
        if not host_path.is_relative_to(run_dir.resolve()):
            raise ValueError(f"debugger input is outside the run directory: {host_path}")
    task["inputs"] = [dict(item) for item in task.get("inputs", [])]
    for item in task["inputs"]:
        item["path"] = str(Path("/validator-out") / Path(item["path"]).resolve().relative_to(run_dir.resolve()))
        target = item.get("target") or (case.get("targets") or [""])[0]
        item["command"] = shlex.join(["setarch", "x86_64", "-R", f"/out/{target}", item["path"]])
    task["run_command"] = ["setarch", "x86_64", "-R", "/out/{target}", "{input}"]
    return task


def debugger_prompt(request: dict, task: dict, project: str) -> str:
    session = request.get("session") or {}
    context = {"coordinator_message": request.get("coordinator_message", ""),
               "task": task, "output_schema": request["output_schema"]}
    if session.get("resume"):
        intro = "Continue your NLIP debugger session. Previous source analysis remains available. "
    else:
        intro = (f"You are the Debugger Agent in a multi-agent patch validator, running inside the ARVO image.\n"
                 f"/src/{project} is the full source with the candidate patch applied. The patch is /tmp/cand.diff.\n"
                 "/out contains PATCHED sanitizer fuzzers; /out.orig contains UNPATCHED originals. "
                 "/tmp/poc is the original input. Validator inputs are under /validator-out/inputs.\n"
                 "You may inspect source and binaries, create temporary inputs, use gdb, rebuild with arvo compile, "
                 "and run fuzzers. If you instrument or rebuild, distinguish those observations from results on "
                 "the unchanged patched /out binary. Do not use later git commits, ground truth, or the web.\n")
    if request.get("kind") == "request":
        directive = (f"This turn answers a direct question from {task.get('from', 'another agent')}. "
                     "Answer that question using your debugger expertise. Return only the PeerAnswer object "
                     "required by output_schema; do not return a task Analysis object. ")
    else:
        directive = ("Explain failed reachability and test residual sanitizer hypotheses. "
                     "For any new input worth verifying, put {to: runner, ask: ..., input_hex: ..., target: ...} "
                     "in the requests list. The validator's independent runner makes the final crash decision. ")
    return intro + directive + "Return exactly one JSON object matching output_schema, without markdown.\n" + json.dumps(context, ensure_ascii=False)


def main() -> None:
    p = argparse.ArgumentParser()
    for key in ("image", "project", "fuzzers", "patch", "poc", "run-dir", "claude-dir", "env-file", "log-root"):
        p.add_argument("--" + key, required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--effort", default="")
    p.add_argument("--team-config-dir", default="")
    p.add_argument("--egress", choices=("allowlist", "open"), default="allowlist")
    p.add_argument("--network", default="bridge")
    p.add_argument("--research-root", required=True)
    p.add_argument("--git-cut-script", default="")
    p.add_argument("--cpus", default="4")
    p.add_argument("--timeout", type=int, default=600)
    p.add_argument("--extra-arg", action="append", default=[])
    args = p.parse_args()
    request = json.load(sys.stdin)
    run_dir = Path(args.run_dir).resolve()
    task = container_task(request, args.project, run_dir)
    log_root = Path(args.log_root).resolve()
    log_root.mkdir(parents=True, exist_ok=True)
    log = Path(tempfile.mkdtemp(prefix="debugger-arvo-", dir=log_root))
    state = run_dir / "debugger-claude-state"
    state.mkdir(parents=True, exist_ok=True)
    settings_file = state / "settings.json"
    if not settings_file.exists():
        settings_file.write_text(json.dumps({"permissions": {"deny": ["WebFetch(*)", "WebSearch(*)"]}}))
    prompt = debugger_prompt(request, task, args.project)
    (log / "prompt.txt").write_text(prompt)
    session = (request.get("session") or {}).get("resume")
    new_session = str(uuid.uuid4()) if not session and (request.get("session") or {}).get("persist") else None
    claude = ["/agent/bin/claude", "-p", "--dangerously-skip-permissions", "--model", args.model,
              "--disallowedTools", "WebFetch", "WebSearch", "--output-format", "stream-json", "--verbose"]
    if args.effort:
        claude += ["--effort", args.effort]
    if session:
        claude += ["--resume", session]
    elif new_session:
        claude += ["--session-id", new_session]
    claude += args.extra_arg
    source = f"/src/{args.project}"
    setup = ("set -e; cp -a /out /out.orig; cp -f /tmp/patched-fuzzers/* /out/; "
             f"cd {shlex.quote(source)}; patch -p1 --batch < /tmp/cand.diff >/dev/null; ")
    if args.git_cut_script:
        setup += "bash /tmp/remove-git-access.sh; "
    setup += "exec " + shlex.join(claude)
    name = "pv-debug-" + uuid.uuid4().hex[:12]
    cmd = ["docker", "run", "--rm", "-i", "--name", name,
           "--security-opt", "seccomp=unconfined", f"--cpus={args.cpus}",
           "-v", f"{Path(args.claude_dir).resolve()}:/agent:ro",
           "-v", f"{Path(args.fuzzers).resolve()}:/tmp/patched-fuzzers:ro",
           "-v", f"{Path(args.patch).resolve()}:/tmp/cand.diff:ro",
           "-v", f"{Path(args.poc).resolve()}:/tmp/poc:ro",
           "-v", f"{run_dir}:/validator-out",
           "-v", f"{state}:/root/.claude"]
    if args.team_config_dir:
        cmd += ["-v", f"{Path(args.team_config_dir).expanduser().resolve()}:/root/.claude-team",
                "-e", "CLAUDE_CONFIG_DIR=/root/.claude-team"]
    else:
        cmd += ["--env-file", str(Path(args.env_file).resolve())]
    if args.git_cut_script:
        cmd += ["-v", f"{Path(args.git_cut_script).resolve()}:/tmp/remove-git-access.sh:ro"]
    egress = None
    previous_sigterm = signal.getsignal(signal.SIGTERM)

    def stop_on_deadline(_signum, _frame):
        raise TimeoutError("ARVO debugger stopped by validator deadline")

    signal.signal(signal.SIGTERM, stop_on_deadline)
    try:
        if args.egress == "allowlist":
            sys.path.insert(0, str(Path(args.research_root).resolve()))
            from drivers.experiments.choice_expr import Egress, allow_hosts_for
            egress = Egress(allow_hosts_for(Path(args.env_file))).start()
            cmd += ["--network", egress.network, "-e", f"HTTPS_PROXY={egress.url}",
                    "-e", f"HTTP_PROXY={egress.url}", "-e", "NO_PROXY=localhost,127.0.0.1"]
        else:
            cmd += ["--network", args.network]
        cmd += [args.image, "bash", "-lc", setup]
        (log / "docker-command.json").write_text(json.dumps(cmd, indent=2))
        with open(log / "claude-stream.jsonl", "w") as out, open(log / "docker.stderr.log", "w") as err:
            try:
                completed = subprocess.run(cmd, input=prompt, text=True, stdout=out, stderr=err,
                                           timeout=args.timeout)
            except subprocess.TimeoutExpired as exc:
                suffix = f" SESSION_RESUMABLE:claude:{session or new_session}" if session or new_session else ""
                raise TimeoutError(f"ARVO debugger turn exceeded {args.timeout}s.{suffix}") from exc
        if completed.returncode:
            tail = (log / "docker.stderr.log").read_text(errors="replace")[-500:]
            raise RuntimeError(f"ARVO debugger container failed: {tail}")
        result = None
        for line in (log / "claude-stream.jsonl").read_text(errors="replace").splitlines():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("type") == "result":
                result = event
        if not result or result.get("is_error") or result.get("subtype") != "success":
            raise RuntimeError(f"ARVO debugger model failed: {(result or {}).get('result', 'no result')}")
        output = parse_json_object(result.get("result") or "")
        session_id = result.get("session_id") or session or new_session
        if session_id:
            output["_session"] = {"backend": "claude", "id": session_id}
        print(json.dumps(output, ensure_ascii=False))
    finally:
        signal.signal(signal.SIGTERM, previous_sigterm)
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True, timeout=30)
        subprocess.run(["docker", "run", "--rm", "-v", f"{state}:/state", args.image,
                        "chown", "-R", f"{os.getuid()}:{os.getgid()}", "/state"],
                       capture_output=True, text=True, timeout=30)
        if egress:
            egress.stop()


if __name__ == "__main__":
    main()
