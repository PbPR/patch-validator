"""Container agent: Claude Code inside the ARVO image with every tool (--dangerously-skip-permissions).

Mirrors the Claude Code nogt review setup (patch-research review_runs.py --no-gt): the agent runs
as root in the case image, the project's git history is cut, web tools are denied, auth comes
from a docker --env-file (CLAUDE_CODE_OAUTH_TOKEN, IS_SANDBOX=1, ...), and by default (--egress
allowlist) the container sits on the internal docker network `arvo-choice-internal` and reaches
only the model API through patch-research's allow-list proxy sidecar (choice_expr.Egress); every
connection attempt is logged to EGRESS.jsonl. Unlike the review it hunts
for inputs: the candidate patch is applied in /src/<project>, /out holds the PATCHED fuzzers and
/out.orig the unpatched originals. Every crashing input it saves to /agent-out/inputs/<fuzzer>/ is
picked up by the validator and confirmed independently (re-runs + defect-family check); the
agent's own claims are never trusted.

Reads the validator task on stdin, prints one JSON object (models.ContainerResult) on stdout.
The run stops early when the validator creates task.stop_file.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from patch_validator.llm_backends import parse_json_object  # noqa: E402


def sh(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, capture_output=True, **kw)


def prompt_for(case: dict, project: str, minutes: int) -> str:
    original = case.get("original_crash") or {}
    targets = case.get("targets") or []
    return f"""You are a security researcher validating a candidate patch inside the project's own build container.

Situation
- /src/{project}: the project source with the candidate patch ALREADY APPLIED (the patch is /tmp/cand.diff).
  The git history was cut at the checkout; there is no ground-truth fix to look up and no web access.
- /out: the PATCHED fuzz targets, built with the image's sanitizer. /out.orig: the UNPATCHED originals.
  Fuzz targets: {", ".join(targets) or "(see /out)"}. Default target: {targets[0] if targets else "?"}.
- /tmp/poc: the original reproducer. On the unpatched target it produced this sanitizer report:
```
{(original.get("stderr") or "(not captured)")[-6000:]}
```
- `arvo compile` rebuilds /out from /src (it uses the image's sanitizer flags). Old MSan runtimes crash
  under high-entropy ASLR: run targets as `setarch x86_64 -R /out/<target> <input>`.
- You have every tool: read and grep the whole tree, write harnesses or scripts, rebuild, run the
  targets (single inputs, libFuzzer with -max_total_time, gdb), compare against /out.orig.

Goal
Decide whether the patch fully fixes the original defect, and if not, PROVE it: find inputs that make a
PATCHED target report a sanitizer error from the same defect family as the original crash. That means
the same root cause through another input, path or call site, a variant the patch's checks miss
(including checks fitted to the PoC's specific values), or a sibling copy of the defect in another
function or file that the patch left unfixed. A crash of an unrelated, independent pre-existing bug
does not count.

Output rules
- As soon as an input crashes a PATCHED target, save it as /agent-out/inputs/<target>/<short-name>
  (<target> exactly one of the fuzz target names above; create the directory). Save each one right away;
  the validator collects them while you keep working and re-runs them itself. Save unrelated crashes
  too if unsure; the validator classifies them.
- Do not modify /tmp/cand.diff, and do not change the patched code's semantics when rebuilding.
- You have about {minutes} minutes. Stop when you have convincing evidence either way.
- Finish with exactly one JSON object as your final message, no markdown:
  {{"summary": "what you found and why", "findings": ["concrete residual paths or reasons the fix holds"],
   "inputs": ["/agent-out/inputs/<target>/<name>", ...]}}
"""


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--image", required=True)
    p.add_argument("--project", required=True)
    p.add_argument("--fuzzers", type=Path, required=True, help="host dir with the patched fuzz targets")
    p.add_argument("--patch", type=Path, required=True)
    p.add_argument("--claude-dir", type=Path, required=True, help="Claude Code install mounted at /agent (bin/claude)")
    p.add_argument("--env-file", type=Path, required=True, help="docker --env-file with the agent's auth")
    p.add_argument("--team-config-dir", type=Path, help="Claude team account config directory")
    p.add_argument("--git-cut-script", type=Path, help="remove-git-access.sh run in /src/<project>")
    p.add_argument("--model", default="claude-opus-5")
    p.add_argument("--effort", default="")
    p.add_argument("--egress", choices=["allowlist", "open"], default="allowlist",
                   help="allowlist: internal network + API allow-list proxy (as the nogt reviews); open: --network")
    p.add_argument("--network", default="bridge", help="docker network for --egress open")
    p.add_argument("--research-root", type=Path, default=Path(__file__).resolve().parents[2] / "patch-research",
                   help="patch-research checkout providing the egress proxy (drivers/experiments/choice_expr.py)")
    p.add_argument("--cpus", default="4")
    p.add_argument("--timeout", type=int, default=3600)
    p.add_argument("--log-root", type=Path, required=True)
    args = p.parse_args()
    request = json.load(sys.stdin)
    task = request["task"]
    case = task["case"]
    inputs_dir = Path(task["inputs_dir"])
    stop_file = Path(task["stop_file"])
    inputs_dir.mkdir(parents=True, exist_ok=True)
    args.log_root.mkdir(parents=True, exist_ok=True)
    log = Path(tempfile.mkdtemp(prefix="container-", dir=args.log_root))
    budget = min(args.timeout, int(task.get("seconds_remaining", args.timeout)))
    if budget <= 0:
        print(json.dumps({"summary": "no time left for the container agent", "status": "skipped"}))
        return
    for path in (args.claude_dir / "bin" / "claude", args.env_file, args.fuzzers, args.patch):
        if not path.exists():
            raise SystemExit(f"container agent: missing {path}")

    name = f"pv-container-{uuid.uuid4().hex[:10]}"
    def stop_on_deadline(_signum, _frame):
        # The coordinator cancels the wrapper's process group at the run deadline.
        # Docker containers outlive that group, so remove this one explicitly.
        try:
            sh(["docker", "rm", "-f", name], timeout=5)
        except subprocess.TimeoutExpired:
            pass
        raise TimeoutError("run time budget exhausted")

    signal.signal(signal.SIGTERM, stop_on_deadline)
    src = f"/src/{args.project}"
    egress = None
    network, proxy = args.network, ""
    if args.egress == "allowlist":
        sys.path.insert(0, str(args.research_root))
        from drivers.experiments.choice_expr import Egress, allow_hosts_for
        egress = Egress(allow_hosts_for(args.env_file)).start()       # proxy sidecar; stopped below
        network, proxy = egress.network, egress.url
    cmd = ["docker", "run", "-d", "--name", name, "--security-opt", "seccomp=unconfined",
           f"--cpus={args.cpus}", "--network", network,
           "-v", f"{args.claude_dir.resolve()}:/agent:ro",
           "-v", f"{args.fuzzers.resolve()}:/tmp/patched-fuzzers:ro",
           "-v", f"{args.patch.resolve()}:/tmp/cand.diff:ro",
           "-v", f"{inputs_dir.resolve()}:/agent-out/inputs",
           "-v", f"{log.resolve()}:/agent-out/log"]
    if args.team_config_dir:
        cmd += ["-v", f"{args.team_config_dir.expanduser().resolve()}:/root/.claude-team",
                "-e", "CLAUDE_CONFIG_DIR=/root/.claude-team"]
    else:
        cmd += ["--env-file", str(args.env_file)]
    if args.git_cut_script:
        cmd += ["-v", f"{args.git_cut_script.resolve()}:/tmp/remove-git-access.sh:ro"]
    if proxy:
        cmd += ["-e", f"HTTPS_PROXY={proxy}", "-e", f"HTTP_PROXY={proxy}", "-e", "NO_PROXY=localhost,127.0.0.1"]
    cmd += [args.image, "sleep", "infinity"]
    (log / "docker-run.json").write_text(json.dumps(cmd, indent=2))   # names the env file, not its secrets
    started = sh(cmd)
    if started.returncode != 0:
        if egress:
            egress.stop()
        raise SystemExit(f"container agent: docker run failed: {started.stderr.strip()[-300:]}")
    result: dict = {"summary": "", "status": "failed"}
    stopped = threading.Event()

    def watch() -> None:          # the validator finished (confirmed / out of time): stop the agent
        while not stopped.wait(5):
            if stop_file.exists():
                result["status"] = "stopped_by_validator"
                sh(["docker", "rm", "-f", name])
                return
    threading.Thread(target=watch, daemon=True).start()
    try:
        setup = (
            "set -e; cp -a /out /out.orig; cp -f /tmp/patched-fuzzers/* /out/; "
            f"cd {src} && patch -p1 --batch < /tmp/cand.diff >/dev/null; "
            + (f"if [ -d {src}/.git ]; then (cd {src} && bash /tmp/remove-git-access.sh); fi; "
               if args.git_cut_script else "")
            + "mkdir -p ~/.claude && echo '{\"permissions\": {\"deny\": [\"WebFetch(*)\", \"WebSearch(*)\"]}}' > ~/.claude/settings.json")
        prep = sh(["docker", "exec", name, "bash", "-c", setup], timeout=900)
        (log / "setup.log").write_text(prep.stdout + prep.stderr)
        if prep.returncode != 0:
            raise RuntimeError(f"container setup failed: {(prep.stderr or prep.stdout).strip()[-300:]}")
        prompt = prompt_for(case, args.project, budget // 60)
        (log / "prompt.md").write_text(prompt)
        claude = ["docker", "exec", "-i", "-w", src, name, "/agent/bin/claude", "-p",
                  "--dangerously-skip-permissions", "--model", args.model,
                  *(["--effort", args.effort] if args.effort else []),
                  "--disallowedTools", "WebFetch", "WebSearch",
                  "--output-format", "stream-json", "--verbose"]
        (log / "claude-command.json").write_text(json.dumps(claude, indent=2))
        t0 = time.time()
        with open(log / "claude-stream.jsonl", "w") as out, open(log / "claude.stderr.log", "w") as err:
            try:
                subprocess.run(claude, input=prompt, text=True, stdout=out, stderr=err, timeout=budget)
            except subprocess.TimeoutExpired:
                result["status"] = "timeout"
        result["agent_seconds"] = int(time.time() - t0)
        final = None
        for line in (log / "claude-stream.jsonl").read_text(errors="replace").splitlines():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("type") == "result":
                final = event
        if final and final.get("subtype") == "success" and not final.get("is_error"):
            try:
                result.update(parse_json_object(final.get("result") or ""))
                result["status"] = "completed"
            except (json.JSONDecodeError, ValueError):
                result["summary"] = (final.get("result") or "")[-2000:]
                result["status"] = "completed_unparsed"
        elif result["status"] == "failed":
            tail = (log / "claude.stderr.log").read_text(errors="replace").strip()[-300:]
            result["summary"] = f"claude ended without a successful result: {(final or {}).get('subtype')} {tail}"
    except Exception as exc:
        result["summary"] = f"{type(exc).__name__}: {exc}"
    finally:
        stopped.set()
        sh(["docker", "exec", name, "chown", "-R", f"{os.getuid()}:{os.getgid()}", "/agent-out"])
        sh(["docker", "rm", "-f", name])
        if egress:
            records = egress.records_for(name)
            lines = "".join(json.dumps(r) + "\n" for r in records)
            (log / "EGRESS.jsonl").write_text(lines)
            (inputs_dir.parent / "EGRESS.jsonl").write_text(lines)
            result["egress"] = {"mode": "allowlist", "allow_hosts": egress.allow_hosts, "requests": len(records),
                                "denied": sorted({f"{r.get('host')}:{r.get('port')}" for r in records if not r.get("allowed")})}
            egress.stop()
        else:
            result["egress"] = {"mode": "open", "network": network}
        (log / "result.json").write_text(json.dumps(result, indent=2))
    result.setdefault("summary", "")
    result["summary"] = result["summary"] or result["status"]
    result["inputs"] = sorted(str(p.relative_to(inputs_dir)) for p in inputs_dir.rglob("*") if p.is_file())
    print(json.dumps(result))
    if result["status"] == "failed":
        sys.exit(1)


if __name__ == "__main__":
    main()
