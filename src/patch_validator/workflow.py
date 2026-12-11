"""Every role exchanges NLIP messages through the bus; feedback returns each round."""
from __future__ import annotations

import base64
import hashlib
import itertools
import json
import re
import shlex
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

from .agents import invoke
from .models import (Analysis, CaseConfig, Candidate, ContainerResult, FamilyVerdict, FuzzMonitorResult,
                     Generation, Hypothesis, InvariantResult, PeerAnswer, ROLES)
from .collaboration import NO_LIVE_REQUESTS, PEER_ROLES, Broker, Conversations, answers_message, brief
from .protocol import AgentServer, Bus, Router
from .process import ProcessDeadline, execute
from .relation import apply_judgement, classify, family_payload, related
from .runner import Runner, sanitizer_signal

PV_ASK = Path(__file__).resolve().parents[2] / "examples" / "pv_ask.py"


def usage_limit_error(exc: Exception) -> bool:
    message = str(exc).lower()
    return "session limit" in message or "usage limit" in message or "rate limit exceeded" in message


def _read(path: Path, limit: int = 120000) -> str:
    return path.read_text(errors="replace")[:limit]


def collect_crash_evidence(config: CaseConfig, base: Path, out: Path) -> dict:
    """Replay the original PoC on an unpatched sanitizer target."""
    if not config.vulnerable_run:
        return {"status": "not_configured", "sanitizer": None}
    poc = (Path(config.poc) if Path(config.poc).is_absolute() else base / config.poc).resolve()
    argv = [part.replace("{input}", str(poc)).replace("{workspace}", str((Path(config.source_dir) if Path(config.source_dir).is_absolute() else base / config.source_dir).resolve()))
            for part in config.vulnerable_run]
    result = execute(argv, cwd=base, timeout=config.run_timeout)
    (out / "original-poc-execution.json").write_text(json.dumps(result, indent=2))
    sanitizer = sanitizer_signal(result["stderr"])
    status = ("timeout" if result["timed_out"] else
              "captured" if sanitizer else "no_sanitizer_signal" if result["returncode"] == 0 else
              "execution_failed")
    return {"status": status, "sanitizer": sanitizer,
            "returncode": result["returncode"], "timed_out": result["timed_out"],
            "stderr": result["stderr"][-12000:] if sanitizer else result["stderr"][-1000:],
            "artifact": str(out / "original-poc-execution.json")}


CLONE_EXT = ("*.c", "*.cc", "*.cpp", "*.cxx", "*.h", "*.hh", "*.hpp")


def clone_candidates(source: Path, patch: str, limit: int = 8) -> list[dict]:
    """Unpatched files that repeat code from the patched hunks: likely copy-pasted siblings of the defect.

    Removed and context lines of each hunk are searched verbatim across the tree; files (other than
    the patched ones) matching several distinct lines are listed with the matching lines.
    """
    patched, lines = set(), set()
    for line in patch.splitlines():
        m = re.match(r"diff --git a/(\S+) b/\S+", line)
        if m:
            patched.add(m.group(1))
            continue
        if line.startswith(("---", "+++", "@@")) or not line[:1] in ("-", " "):
            continue
        text = line[1:].strip()
        if len(text) >= 20 and re.search(r"[(=]", text) and not text.startswith(("/*", "*", "//", "#include")):
            lines.add(text)
    if not lines:
        return []
    with tempfile.NamedTemporaryFile("w", suffix=".patterns", delete=False) as handle:
        handle.write("\n".join(sorted(lines)) + "\n")
    pattern_file = Path(handle.name)
    try:
        found = execute(["grep", "-rnF", "-f", str(pattern_file), *[f"--include={e}" for e in CLONE_EXT], "."],
                        cwd=source, timeout=60)
    finally:
        pattern_file.unlink(missing_ok=True)
    hits: dict[str, dict[str, str]] = {}
    for row in found["stdout"].splitlines():
        m = re.match(r"\./([^:]+):(\d+):(.*)", row)
        if not m or m.group(1) in patched:
            continue
        text = m.group(3).strip()
        if text in lines:
            hits.setdefault(m.group(1), {}).setdefault(text, f"{m.group(1)}:{m.group(2)}: {text}")
    ranked = sorted(((f, v) for f, v in hits.items() if len(v) >= 3), key=lambda kv: -len(kv[1]))[:limit]
    return [{"file": f, "shared_lines": len(v), "examples": list(v.values())[:6]} for f, v in ranked]


def context(config: CaseConfig, base: Path) -> dict:
    resolve = lambda p: (Path(p) if Path(p).is_absolute() else base / p).resolve()
    source = resolve(config.source_dir)
    files = {}
    for name in config.source_files + config.specification_files:
        target = (source / name).resolve()
        if not target.is_relative_to(source) or not target.is_file():
            raise ValueError(f"invalid source/specification file: {name}")
        files[name] = _read(target)
    poc = resolve(config.poc).read_bytes()
    result = {"targets": config.targets, "patch": _read(resolve(config.patch), 32000),
              "poc_base64": base64.b64encode(poc).decode(),
              "files": files}
    if config.failure_db:
        result["failure_db"] = _read(resolve(config.failure_db), 32000)
    focus_files = {}
    default_checkpoints = []
    current_file = None
    for line in result["patch"].splitlines():
        match = re.match(r"diff --git a/(\S+) b/\S+", line)
        if match:
            current_file = match.group(1)
            continue
        hunk = re.match(r"@@ -(\d+)", line)
        if hunk and current_file in files and current_file not in focus_files:
            context_name = line.split("@@", 2)[-1]
            functions = re.findall(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", context_name)
            if functions:
                default_checkpoints.append({"label": f"c{len(default_checkpoints)}",
                                            "location": functions[-1],
                                            "expected_text": functions[-1],
                                            "purpose": "Entry to the function containing the patch"})
            lines = files[current_file].splitlines()
            center = int(hunk.group(1))
            start, end = max(0, center - 260), min(len(lines), center + 80)
            focus_files[current_file] = "\n".join(f"{i+1}: {lines[i]}" for i in range(start, end))
    result["focus_files"] = focus_files
    result["default_checkpoints"] = default_checkpoints
    try:
        result["clone_candidates"] = clone_candidates(source, result["patch"])
    except Exception:      # a hint only; never fail the run over it
        result["clone_candidates"] = []
    return result


def load_pattern_skill(config: CaseConfig, base: Path) -> dict | None:
    if not config.pattern_skill_dir:
        return None
    root = (Path(config.pattern_skill_dir) if Path(config.pattern_skill_dir).is_absolute()
            else base / config.pattern_skill_dir).resolve()
    names = ["SKILL.md", "references/axes.md", "references/rules.md",
             "references/patterns/consumer.md", "references/patterns/consequence.md",
             "references/patterns/route_gate.md", "references/patterns/poc_overfit.md",
             "schema/verdict.json"]
    documents = {}
    for name in names:
        path = (root / name).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            raise ValueError(f"missing pattern skill resource: {name}")
        documents[name] = _read(path, 32000)
    return {"name": root.name, "documents": documents}


def validate_config(config: CaseConfig) -> None:
    required = set(ROLES[:4]) - set(config.agents) - set(config.endpoints)
    if required:
        raise ValueError(f"missing agent backends/endpoints: {', '.join(sorted(required))}")
    extra = (set(config.agents) | set(config.endpoints)) - set(ROLES)
    if extra:
        raise ValueError(f"unknown roles: {', '.join(sorted(extra))}")


def run(config: CaseConfig, config_dir: Path, out: Path) -> dict:
    validate_config(config)
    if out.exists() and any(out.iterdir()):
        raise ValueError("output directory must be empty")
    out.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    deadline = started + config.time_budget_seconds if config.time_budget_seconds else float("inf")
    ctx = context(config, config_dir)
    pattern_skill = load_pattern_skill(config, config_dir)
    runner = Runner(config, config_dir, out)
    rounds: list[dict] = []
    endpoints = dict(config.endpoints)
    run_id = uuid.uuid4().hex
    lock = threading.RLock()                 # shared state touched by router/container threads

    def agent_handler(role: str, backend):
        # The NLIP main message (natural language) and the message kind reach the agent.
        return lambda payload, delivery: invoke(role, backend, payload, config_dir.parent,
                                                instruction=delivery.instruction, kind=delivery.packet.kind)

    def agent_timeout(role: str) -> float:
        base = config.agents[role].timeout + 30 if role in config.agents else 240
        return max(1, min(base, deadline - time.monotonic()))

    with ExitStack() as stack:
        scope = stack.enter_context(ProcessDeadline(deadline if config.time_budget_seconds else None))
        for role, backend in config.agents.items():
            if role not in endpoints:
                handler = agent_handler(role, backend)
                endpoints[role] = stack.enter_context(AgentServer(
                    role, scope.wrap(handler) if scope else handler, run_id=run_id)).url
        endpoints["crash_evidence"] = stack.enter_context(AgentServer(
            "crash_evidence", scope.wrap(lambda p: collect_crash_evidence(config, config_dir, out))
            if scope else lambda p: collect_crash_evidence(config, config_dir, out))).url
        endpoints["runner"] = stack.enter_context(AgentServer(
            "runner", scope.wrap(lambda p: runner.prepare() if p["action"] == "prepare" else runner.run(p))
            if scope else lambda p: runner.prepare() if p["action"] == "prepare" else runner.run(p))).url
        bus = Bus(endpoints, out / "nlip.jsonl", run_id, deadline if config.time_budget_seconds else None)
        try:
            crash_evidence = bus.ask("crash_evidence", "Run the original PoC on the unpatched sanitizer target and return its diagnostic.",
                                     {"action": "reproduce_original"}, timeout=config.run_timeout + 30)
            ctx["original_crash"] = crash_evidence
            build = bus.ask("runner", "Build the patched target with sanitizers.", {"action": "prepare"},
                            timeout=config.build_timeout + 40)
            if build["status"] != "built":
                expired = config.time_budget_seconds and deadline <= time.monotonic()
                report = {"verdict": "inconclusive", "reason": build["status"], "build": build,
                          "stop_reason": "time_budget" if expired else build["status"]}
                (out / "report.json").write_text(json.dumps(report, indent=2))
                return report
            ctx["patched_source_dir"] = str(runner.repo)
            seen: set[str] = set()
            seen_results: dict[str, dict] = {}
            inflight: dict[str, threading.Event] = {}
            request_seq = itertools.count(1)
            feedback_log: list[dict] = []          # every feedback item, in order (sessions get deltas)
            side_executions: list[dict] = []       # runner requests / container inputs since the last flush
            history = {"tested": 0, "related": [], "unrelated": [], "last_executions": [], "tried_hypotheses": []}

            # ---- NLIP collaboration: router for live direct requests, sessions, request broker ----
            agent_roles = {r for r in endpoints if r not in ("runner", "crash_evidence", "container")}
            router = None
            nlip_info = None
            if config.peer_requests and config.live_requests and config.live_request_budget:
                router = stack.enter_context(Router(
                    run_id, lambda text, packet: live_route(text, packet),
                    senders=agent_roles - set(NO_LIVE_REQUESTS),
                    targets=(agent_roles & set(PEER_ROLES)) | {"runner"}, max_depth=1,
                    budget=config.live_request_budget,
                    authorize=lambda token, sender: conv.authorize(token, sender)))
                nlip_info = {"router": router.url, "run_id": run_id, "targets": config.targets,
                             "ask_command": f"{sys.executable} {PV_ASK}"}
            conv = Conversations(bus, ctx, feedback_log, enabled=config.conversations, nlip=nlip_info,
                                 timeout_for=agent_timeout,
                                 deadline=deadline if config.time_budget_seconds else None)

            def remember(result: dict) -> None:
                with lock:
                    history["tested"] += 1
                    rel = result.get("relation") or {}
                    if result.get("confirmed"):
                        site = ((rel.get("new") or {}).get("sink") or [["?", "?"]])[0]
                        (history["related"] if related(rel or {"relation": "unknown"}) else history["unrelated"]).append(
                            f"{site[0]} at {site[1]}" if isinstance(site, (list, tuple)) else str(site))

            def confirm(result: dict, candidate: dict, checkpoints: list) -> dict:
                """Independent re-runs, then the defect-family relation (heuristic, then family agent)."""
                if not result["reproduced"]:
                    return result
                result["confirmed"] = False
                for _ in range(3):
                    second = bus.ask("runner", "Independently rerun this exact input.",
                                     {"action": "execute", "candidate": candidate, "checkpoints": checkpoints},
                                     timeout=config.run_timeout + 30)
                    if second["reproduced"] and second["sanitizer"] == result["sanitizer"]:
                        result["confirmed"] = True
                        break
                if result["confirmed"]:
                    # Count it only if it is the original defect family, not an unrelated pre-existing bug.
                    result["relation"] = classify(crash_evidence.get("stderr") if crash_evidence.get("sanitizer") else None,
                                                  result["execution"]["stderr"])
                    if not related(result["relation"]) and "family" in endpoints:
                        # Frames differ; let an agent compare root causes in the source (siblings).
                        try:
                            heuristic = result["relation"]
                            verdict = conv.ask("family", brief("family", 0, {
                                "extra": f"Crash of input {candidate.get('name')} on {result.get('target') or 'the default target'}: "
                                         f"the stack-frame heuristic said unrelated ({heuristic.get('reason')}). "
                                         "Compare root causes in the source and decide."}),
                                {**family_payload(ctx, result, heuristic, candidate.get("rationale", "")),
                                 **({"deadline_monotonic": deadline} if config.time_budget_seconds else {})})
                            result["relation"] = apply_judgement(heuristic, FamilyVerdict.model_validate(verdict).model_dump())
                        except Exception as exc:
                            result["relation"] = apply_judgement(result["relation"], None, f"{type(exc).__name__}: {exc}")
                return result

            def run_request(sender: str, req: dict, round_no: int) -> dict:
                """An agent asked the runner (over NLIP) to execute an input: run, confirm, report."""
                hexdata = (req.get("input_hex") or "").replace(" ", "")
                try:
                    data = bytes.fromhex(hexdata)
                except ValueError:
                    return {"error": "input_hex is not valid hex"}
                if not data or len(data) > 1_048_576:
                    return {"error": "input must be 1 byte .. 1 MiB"}
                target = req.get("target") if req.get("target") in config.targets else None
                if req.get("target") and target is None:
                    return {"error": f"unknown target {req.get('target')!r}; targets: {', '.join(config.targets[:20])}"}
                if deadline <= time.monotonic():
                    return {"error": "time budget exhausted"}
                key = f"{hashlib.sha256(data).hexdigest()}:{target or ''}"
                with lock:                          # claim the input atomically; duplicates wait for its result
                    if key in seen_results:
                        return {**seen_results[key], "note": "this input already ran; earlier result"}
                    waiting = inflight.get(key)
                    if waiting is None:
                        if key in seen:
                            return {"note": "this input was already executed by the validator; see sanitizer_feedback"}
                        seen.add(key)
                        inflight[key] = threading.Event()
                        name = f"{sender}-request-{next(request_seq)}"
                if waiting is not None:
                    waiting.wait(timeout=config.run_timeout * 5 + 120)
                    with lock:
                        return {**seen_results.get(key, {"note": "a concurrent request for this input did not finish"}),
                                "note": "this input already ran; earlier result"}
                try:
                    return execute_request(sender, req, data, target, key, name)
                finally:
                    with lock:
                        inflight.pop(key).set()

            def execute_request(sender: str, req: dict, data: bytes, target, key: str, name: str) -> dict:
                candidate = Candidate(name=name[:100],
                                      data_base64=base64.b64encode(data).decode(), hypothesis_ids=[f"request:{sender}"],
                                      target=target, rationale=req.get("ask", "")[:2000]).model_dump()
                result = bus.ask("runner", req.get("ask") or "Execute this input.",
                                 {"action": "execute", "candidate": candidate, "checkpoints": []},
                                 timeout=config.run_timeout + 30, sender=sender, kind="request")
                result["source"] = f"request:{sender}"
                confirm(result, candidate, [])
                remember(result)
                summary = {"candidate": result["candidate"], "target": result.get("target"),
                           "reproduced": result["reproduced"], "sanitizer": result["sanitizer"],
                           "confirmed": result.get("confirmed", False),
                           "relation": (result.get("relation") or {}).get("relation"),
                           "stderr_tail": result["execution"]["stderr"][-1500:],
                           "timed_out": result["execution"]["timed_out"]}
                with lock:
                    seen_results[key] = summary
                    side_executions.append(result)
                return summary

            def live_route(text: str, packet) -> dict:
                """Router delivery of an agent's mid-turn request (pv_ask)."""
                if packet.recipient == "runner":
                    return run_request(packet.sender, {**packet.payload, "ask": text}, -1)
                reply = conv.ask(packet.recipient, text,
                                 {"from": packet.sender, "ref": packet.payload.get("ref"), "case": ctx},
                                 kind="request", sender=packet.sender, depth=packet.depth)
                return PeerAnswer.model_validate(reply).model_dump()

            broker = Broker(conv, run_request, enabled=config.peer_requests,
                            max_per_turn=config.max_requests_per_turn, available=agent_roles & set(PEER_ROLES))

            def state(round_no: int, **extra) -> dict:
                with lock:
                    return {**history, "remaining_seconds": (deadline - time.monotonic()) if config.time_budget_seconds else None,
                            "clone_candidates": ctx.get("clone_candidates"),
                            "open_questions": broker.recent_questions(round_no - 1), **extra}

            def collaborate(role: str, task: dict, model, round_no: int, st: dict) -> tuple[dict, list]:
                """A role's turn: brief -> turn -> deliver its requests -> follow-up turn with the answers."""
                output = model.model_validate(conv.ask(role, brief(role, round_no, st), task)).model_dump()
                if container_hit.is_set():
                    return output, []  # A confirmed crash needs no more peer turns.
                answers = broker.resolve(role, output, round_no)
                if answers and any("to" in a for a in answers) and not container_hit.is_set() \
                        and deadline > time.monotonic():
                    # Full task: a resumed session gets the delta (case_ref) from Conversations, a fresh one
                    # needs everything, including the output it is revising.
                    followup = {**task, "answers": answers, "previous_output": output}
                    try:
                        revised = model.model_validate(conv.ask(role, answers_message(answers), followup)).model_dump()
                        # Requests made in the follow-up are answered at this role's next turn.
                        later = broker.resolve(role, revised, round_no)
                        conv.state(role).pending.extend(a for a in later if "to" in a)
                        output = revised
                    except Exception as exc:
                        if usage_limit_error(exc):
                            raise
                        output["followup_error"] = f"{type(exc).__name__}: {exc}"
                return output, answers

            def flush_side(round_no: int) -> list[dict]:
                with lock:
                    batch, side_executions[:] = list(side_executions), []
                if batch:
                    rounds.append({"round": round_no, "source": "requests", "executions": batch})
                    add_feedback(batch, source="request")
                return batch

            def add_feedback(executions: list[dict], source: str | None = None) -> None:
                items = [{"name": r["candidate"], "sha256": r["sha256"], "target": r.get("target"),
                          "sanitizer": r["sanitizer"], **({"source": source or r.get("source")} if (source or r.get("source")) else {}),
                          **({"relation": r["relation"]["relation"],
                              "note": "UNRELATED to the original defect (" + r["relation"].get("reason", "different root cause") + "): a pre-existing bug that "
                                      "does not count; avoid this path and look for the original defect family, including unfixed sibling copies"}
                             if r.get("relation") and not related(r["relation"]) else
                             {"relation": r["relation"]["relation"]} if r.get("relation") else {}),
                          "reachability": r.get("reachability"),
                          "lost_baseline_checkpoints": r.get("lost_baseline_checkpoints", []),
                          **({"monitor_summary": r["fuzz_monitor"]["summary"]} if r.get("fuzz_monitor") else {}),
                          "stderr": r["execution"]["stderr"][-3000:],
                          "timed_out": r["execution"]["timed_out"]} for r in executions]
                with lock:
                    feedback_log.extend(items)
                    history["last_executions"] = (history["last_executions"] + executions)[-8:]

            def hit(executions: list[dict]) -> bool:
                return any(r.get("confirmed") and related(r.get("relation") or {"relation": "unknown"}) for r in executions)

            # ---- in-container agent (optional) ----
            container_dir = out / "container"
            container_inputs = container_dir / "inputs"
            container_seen: set[str] = set()
            container_future = None
            if "container" in endpoints:
                container_inputs.mkdir(parents=True, exist_ok=True)
                container_pool = stack.enter_context(ThreadPoolExecutor(max_workers=1))
                # Runs before the pool is joined on every exit path (errors included): stop the agent.
                stack.callback(lambda: (container_dir / "STOP").touch())
                container_future = container_pool.submit(bus.ask, "container", brief("container", 0, state(0, extra=(
                    "Work inside the ARVO container with every tool and save each crashing input under "
                    "/agent-out/inputs/<target>/ as soon as you have it."))),
                    {"round": 0, "case": ctx, "inputs_dir": str(container_inputs),
                     "stop_file": str(container_dir / "STOP"),
                     "seconds_remaining": int(deadline - time.monotonic()) if config.time_budget_seconds else 86400},
                    timeout=(config.agents["container"].timeout + 60) if "container" in config.agents else 86400)

            container_scan_lock = threading.Lock()
            container_rounds: list[dict] = []
            container_hit = threading.Event()

            def _collect_container(round_no: int, final: bool = False) -> list[dict]:
                """Execute container-written inputs not seen yet (files settled for 2 s, unless final)."""
                if container_future is None:
                    return []
                executions = []
                for path in sorted(container_inputs.rglob("*")):
                    rel = str(path.relative_to(container_inputs))
                    if not path.is_file() or rel in container_seen:
                        continue
                    try:
                        if not final and time.time() - path.stat().st_mtime < 2:
                            continue
                        data = path.read_bytes()
                    except OSError:
                        continue
                    container_seen.add(rel)
                    if not data or len(data) > 1_048_576 or deadline <= time.monotonic():
                        continue
                    parts = path.relative_to(container_inputs).parts
                    target = parts[0] if len(parts) > 1 and parts[0] in config.targets else None
                    candidate = Candidate(name=("container:" + rel)[:100], data_base64=base64.b64encode(data).decode(),
                                          hypothesis_ids=["container"], target=target,
                                          rationale=f"saved by the in-container agent as {rel}").model_dump()
                    key = f"{hashlib.sha256(data).hexdigest()}:{target or ''}"
                    with lock:
                        if key in seen:
                            continue
                        seen.add(key)
                    result = bus.ask("runner", "Execute this container-agent input and report sanitizer evidence.",
                                     {"action": "execute", "candidate": candidate, "checkpoints": []},
                                     timeout=config.run_timeout + 30)
                    result["source"] = "container"
                    executions.append(confirm(result, candidate, []))
                    remember(result)
                if executions:
                    with lock:
                        (container_rounds if round_no == 0 else rounds).append(
                            {"round": round_no, "source": "container", "executions": executions})
                    add_feedback(executions, source="container")
                    if hit(executions):
                        container_hit.set()
                        (container_dir / "STOP").touch()
                        scope.stop_agents()
                return executions

            def collect_container(round_no: int, final: bool = False) -> list[dict]:
                with container_scan_lock:
                    return _collect_container(round_no, final)

            container_scan_stop = threading.Event()
            container_scan_thread = None
            if container_future is not None:
                def watch_container_inputs():
                    # An agent turn can occupy the coordinator until the run deadline.
                    # Confirm container inputs as they arrive, independent of round boundaries.
                    while not container_scan_stop.wait(1):
                        try:
                            collect_container(0)
                        except Exception as exc:
                            if deadline > time.monotonic():
                                with lock:
                                    container_rounds.append({"round": 0, "source": "container",
                                                             "collection_error": f"{type(exc).__name__}: {exc}",
                                                             "executions": []})
                target = scope.wrap(watch_container_inputs) if scope else watch_container_inputs
                container_scan_thread = threading.Thread(target=target, daemon=True)
                container_scan_thread.start()

            # Deterministic ARVO fuzzing runs beside the NLIP loop. A model is called only
            # when a sanitizer artifact needs a short advisory summary.
            fuzz_dir = out / "background-fuzz"
            fuzz_artifacts = fuzz_dir / "findings"
            fuzz_lib_artifacts = fuzz_dir / "artifacts"
            fuzz_future = None
            fuzz_rounds: list[dict] = []
            fuzz_seen: set[str] = set()
            fuzz_scan_stop = threading.Event()
            fuzz_scan_lock = threading.Lock()
            if config.background_fuzz:
                fuzz_dir.mkdir(parents=True, exist_ok=True)
                fuzz_pool = stack.enter_context(ThreadPoolExecutor(max_workers=1))
                stack.callback(lambda: (fuzz_dir / "STOP").touch())
                fuzz_future = fuzz_pool.submit(execute, config.background_fuzz,
                                               cwd=config_dir.parent, timeout=max(60, deadline - time.monotonic())
                                               if config.time_budget_seconds else 86400, category="fuzz")

            def collect_fuzz(round_no: int, final: bool = False) -> list[dict]:
                if fuzz_future is None:
                    return []
                with fuzz_scan_lock:
                    executions = []
                    artifacts = list(fuzz_artifacts.glob("*/default/crashes/id:*"))
                    artifacts += list(fuzz_lib_artifacts.glob("*/*"))
                    for path in sorted(artifacts):
                        root = fuzz_artifacts if path.is_relative_to(fuzz_artifacts) else fuzz_lib_artifacts
                        target, name = path.relative_to(root).parts[0], path.name
                        rel = f"{target}/{name}"
                        if not path.is_file() or rel in fuzz_seen or target not in config.targets:
                            continue
                        try:
                            if not final and time.time() - path.stat().st_mtime < 2:
                                continue
                            data = path.read_bytes()
                        except OSError:
                            continue
                        fuzz_seen.add(rel)
                        if not data or len(data) > 1_048_576 or deadline <= time.monotonic():
                            continue
                        key = f"{hashlib.sha256(data).hexdigest()}:{target}"
                        with lock:
                            if key in seen:
                                continue
                            seen.add(key)
                        candidate = Candidate(name=("fuzz:" + rel)[:100],
                                              data_base64=base64.b64encode(data).decode(),
                                              hypothesis_ids=["background-fuzz"], target=target,
                                              rationale=f"ARVO fuzzer artifact {rel}").model_dump()
                        result = bus.ask("runner", "Independently execute this ARVO fuzz artifact.",
                                         {"action": "execute", "candidate": candidate, "checkpoints": []},
                                         timeout=config.run_timeout + 30)
                        result["source"] = "background_fuzz"
                        confirm(result, candidate, [])
                        if result.get("confirmed") and "fuzz_monitor" in endpoints:
                            try:
                                note = bus.ask("fuzz_monitor", "Briefly summarize this observed sanitizer crash.",
                                               {"round": round_no,
                                                "case": {"patch": ctx["patch"][:4000],
                                                         "original_crash": {"stderr": (crash_evidence.get("stderr") or "")[-2500:]},
                                                         "patched_source_dir": str(runner.repo)},
                                                "target": target,
                                                "sanitizer": result.get("sanitizer"),
                                                "stderr_tail": result["execution"]["stderr"][-4000:]},
                                               timeout=min(150, agent_timeout("fuzz_monitor")))
                                result["fuzz_monitor"] = FuzzMonitorResult.model_validate(note).model_dump()
                            except Exception as exc:
                                result["fuzz_monitor_error"] = f"{type(exc).__name__}: {exc}"[:300]
                        remember(result)
                        executions.append(result)
                    if executions:
                        with lock:
                            fuzz_rounds.append({"round": round_no, "source": "background_fuzz",
                                                "executions": executions})
                        add_feedback(executions, source="background_fuzz")
                        if hit(executions):
                            container_hit.set()
                            (fuzz_dir / "STOP").touch()
                            scope.stop_agents()
                    return executions

            fuzz_scan_thread = None
            if fuzz_future is not None:
                def watch_fuzz_artifacts():
                    while not fuzz_scan_stop.wait(1):
                        try:
                            collect_fuzz(0)
                        except Exception as exc:
                            if deadline > time.monotonic():
                                with lock:
                                    fuzz_rounds.append({"round": 0, "source": "background_fuzz",
                                                        "collection_error": f"{type(exc).__name__}: {exc}",
                                                        "executions": []})
                target = scope.wrap(watch_fuzz_artifacts) if scope else watch_fuzz_artifacts
                fuzz_scan_thread = threading.Thread(target=target, daemon=True)
                fuzz_scan_thread.start()

            prior_hypotheses: list[dict] = []
            # A dependency analysis with no remaining hypotheses or requests sleeps
            # until execution feedback, peer hypotheses, or a pending answer changes.
            dormant_dependency: tuple[int, str, dict] | None = None
            cached_invariant: dict | None = None
            invariant_feedback_cursor = 0
            baseline_reachability = None
            stop_reason = "round_limit"
            agent_failures = 0
            for round_no in range(1, config.rounds + 1):
                if deadline <= time.monotonic():
                    stop_reason = "time_budget"
                    break
                if hit(collect_container(round_no)) or container_hit.is_set() or hit(flush_side(round_no)):
                    stop_reason = "confirmed"
                    break
                task = {"round": round_no, "case": ctx, "peer_hypotheses": prior_hypotheses,
                        "sanitizer_feedback": [], "baseline_reachability": baseline_reachability}
                if config.time_budget_seconds:
                    task["deadline_monotonic"] = deadline
                st = state(round_no, untested_hypotheses=[h["id"] for h in prior_hypotheses
                                                          if h["id"] not in history["tried_hypotheses"]])
                collaboration: dict = {}
                try:
                    invariant_result = cached_invariant
                    if "invariant" in endpoints:
                        new_evidence = feedback_log[invariant_feedback_cursor:]
                        counterexample = any(
                            item.get("sanitizer") or any(
                                (item.get("reachability") or {}).get("reached", {}).values())
                            for item in new_evidence
                        )
                        if cached_invariant is None or counterexample or conv.state("invariant").pending:
                            invariant_task = {**task, "case": {**ctx, "files": ctx["focus_files"]}}
                            invariant_result, collaboration["invariant"] = collaborate(
                                "invariant", invariant_task, InvariantResult, round_no, st)
                            cached_invariant = invariant_result
                            invariant_feedback_cursor = len(feedback_log)
                    if container_hit.is_set():
                        stop_reason = "confirmed"
                        break
                    if deadline <= time.monotonic():
                        stop_reason = "time_budget"
                        break
                    task["invariants"] = invariant_result["invariants"] if invariant_result else []
                    analysis_roles = list(ROLES[:3])
                    peer_key = json.dumps(prior_hypotheses, sort_keys=True, default=str)
                    feedback_cursor_before = len(feedback_log)
                    analyses = {}
                    if (dormant_dependency is not None
                            and dormant_dependency[0] == len(feedback_log)
                            and dormant_dependency[1] == peer_key
                            and not conv.state("dependency").pending):
                        analyses["dependency"] = dormant_dependency[2]
                        analysis_roles.remove("dependency")
                    with ThreadPoolExecutor(max_workers=max(1, len(analysis_roles))) as pool:
                        futures = {role: pool.submit(collaborate, role,
                                                     {**task, "pattern_skill": pattern_skill} if role == "pattern" else task,
                                                     Analysis, round_no, st)
                                   for role in analysis_roles}
                        for role, f in futures.items():
                            analyses[role], collaboration[role] = f.result()
                    if "dependency" in futures:
                        dependency = analyses["dependency"]
                        dormant_dependency = ((feedback_cursor_before, peer_key, dependency)
                                              if not dependency["hypotheses"] and not dependency["requests"]
                                              and not conv.state("dependency").pending else None)
                    if container_hit.is_set():
                        stop_reason = "confirmed"
                        break
                except Exception as exc:   # one failed agent call must not discard the other rounds
                    if container_hit.is_set():
                        stop_reason = "confirmed"
                        break
                    if deadline <= time.monotonic():
                        stop_reason = "time_budget"
                        break
                    if usage_limit_error(exc):
                        rounds.append({"round": round_no, "agent_error": f"{type(exc).__name__}: {exc}",
                                       "executions": []})
                        stop_reason = "usage_limit"
                        break
                    agent_failures += 1
                    rounds.append({"round": round_no, "agent_error": f"{type(exc).__name__}: {exc}",
                                   "executions": []})
                    if agent_failures >= 3 and all("agent_error" in r for r in rounds[-3:]):
                        stop_reason = "agent_failures"
                        break
                    continue
                agent_failures = 0
                hypotheses = []
                rejected_hypotheses = []
                invariant_ids = {item["id"] for item in task["invariants"]}
                for role, analysis in analyses.items():
                    for item in analysis["hypotheses"]:
                        item = dict(item)
                        if invariant_result and (not item["invariant_ids"] or
                                                 not set(item["invariant_ids"]) <= invariant_ids):
                            rejected_hypotheses.append({"role": role, "id": item["id"],
                                "reason": "hypothesis must reference a defined invariant"})
                            continue
                        item["id"] = role + ":" + item["id"]
                        hypotheses.append(item)
                collab_record = {r: a for r, a in collaboration.items() if a}
                if not hypotheses:
                    rounds.append({"round": round_no, "invariant": invariant_result,
                                   "analyses": analyses, "rejected_hypotheses": rejected_hypotheses,
                                   "collaboration": collab_record, "executions": []})
                    if hit(flush_side(round_no)):
                        stop_reason = "confirmed"
                        break
                    continue
                prior_hypotheses = hypotheses
                checkpoints = list(ctx["default_checkpoints"][:12])
                locations = {item["location"] for item in checkpoints}
                for hypothesis in hypotheses:
                    for checkpoint in hypothesis.get("checkpoints", []):
                        if checkpoint["location"] not in locations and len(checkpoints) < 12:
                            locations.add(checkpoint["location"])
                            checkpoints.append({"label": f"c{len(checkpoints)}",
                                                "location": checkpoint["location"],
                                                "expected_text": checkpoint["expected_text"],
                                                "purpose": checkpoint["purpose"]})
                baseline = None
                if round_no == 1 and config.probe_binary and checkpoints:
                    seed_candidate = {"name": "baseline_poc", "data_base64": ctx["poc_base64"],
                                      "hypothesis_ids": [hypotheses[0]["id"]],
                                      "rationale": "Original PoC path baseline"}
                    baseline = bus.ask("runner", "Measure the original PoC path as a baseline.",
                                       {"action": "execute", "candidate": seed_candidate,
                                        "checkpoints": checkpoints},
                                       timeout=config.run_timeout + config.probe_timeout + 30)
                    baseline_reachability = baseline["reachability"]
                    if baseline["reproduced"]:
                        repeat = bus.ask("runner", "Confirm the original PoC sanitizer failure.",
                                         {"action": "execute", "candidate": seed_candidate,
                                          "checkpoints": checkpoints},
                                         timeout=config.run_timeout + config.probe_timeout + 30)
                        baseline["confirmed"] = bool(repeat["reproduced"] and
                                                     repeat["sanitizer"] == baseline["sanitizer"])
                    seen.add(f'{baseline["sha256"]}:')
                if container_hit.is_set():
                    stop_reason = "confirmed"
                    break
                generator_case = {**ctx, "files": ctx["focus_files"],
                                  "patch": ctx["patch"][:5000]}
                gen_task = {**task, "case": generator_case, "hypotheses": hypotheses,
                            "max_candidates": config.inputs_per_round,
                            "baseline_reachability": baseline_reachability}
                gen_state = state(round_no, untested_hypotheses=[h["id"] for h in hypotheses
                                                                 if h["id"] not in history["tried_hypotheses"]])
                try:
                    generation_raw, collaboration["generator"] = collaborate("generator", gen_task, Generation, round_no, gen_state)
                    generation = Generation.model_validate(generation_raw)
                    if container_hit.is_set():
                        stop_reason = "confirmed"
                        break
                except Exception as exc:
                    if container_hit.is_set():
                        stop_reason = "confirmed"
                        break
                    rounds.append({"round": round_no, "analyses": analyses,
                                   "invariant": invariant_result,
                                   "rejected_hypotheses": rejected_hypotheses,
                                   "baseline": baseline, "collaboration": collab_record,
                                   "generation_error": f"{type(exc).__name__}: {exc}", "executions": []})
                    if usage_limit_error(exc):
                        stop_reason = "usage_limit"
                        break
                    (out / "progress.json").write_text(json.dumps({"completed_rounds": len(rounds),
                        "tested_inputs": len(seen), "last_round": round_no,
                        "remaining_seconds": max(0, int(deadline-time.monotonic()))
                        if config.time_budget_seconds else None}, indent=2))
                    if hit(flush_side(round_no)):
                        stop_reason = "confirmed"
                        break
                    continue
                valid_ids = {h["id"] for h in hypotheses}
                executions = []
                invalid_candidates = list(generation.invalid_candidates)
                for candidate in generation.candidates:
                    if container_hit.is_set():
                        stop_reason = "confirmed"
                        break
                    if deadline <= time.monotonic():
                        stop_reason = "time_budget"
                        break
                    if len(executions) >= config.inputs_per_round:
                        break
                    if not set(candidate.hypothesis_ids) <= valid_ids:
                        invalid_candidates.append({"name": candidate.name,
                                                   "reason": "unknown hypothesis ID"})
                        continue
                    digest = hashlib.sha256(base64.b64decode(candidate.data_base64)).hexdigest()
                    key = f"{digest}:{candidate.target or ''}"
                    with lock:
                        if key in seen:
                            continue
                        seen.add(key)
                    result = bus.ask("runner", "Execute this input and report sanitizer evidence.",
                                     {"action": "execute", "candidate": candidate.model_dump(),
                                      "checkpoints": checkpoints},
                                     timeout=config.run_timeout + 30)
                    if baseline_reachability and result.get("reachability"):
                        base_hits = baseline_reachability.get("reached", {})
                        new_hits = result["reachability"].get("reached", {})
                        result["lost_baseline_checkpoints"] = [label for label, hit_ in base_hits.items()
                                                                if hit_ and not new_hits.get(label, False)]
                    confirm(result, candidate.model_dump(), checkpoints)
                    remember(result)
                    executions.append(result)
                with lock:
                    history["tried_hypotheses"] = list(dict.fromkeys(
                        history["tried_hypotheses"] + [h for c in generation.candidates for h in c.hypothesis_ids]))[-40:]
                rounds.append({"round": round_no, "invariant": invariant_result,
                               "analyses": analyses,
                               "rejected_hypotheses": rejected_hypotheses,
                               "generation": generation.model_dump(),
                               "baseline": baseline,
                               "invalid_candidates": invalid_candidates,
                               "collaboration": {r: a for r, a in collaboration.items() if a},
                               "executions": executions})
                add_feedback(executions)
                if baseline:
                    with lock:
                        feedback_log.append({"name": baseline["candidate"], "sha256": baseline["sha256"],
                                             "sanitizer": baseline["sanitizer"],
                                             "reachability": baseline["reachability"],
                                             "stderr": baseline["execution"]["stderr"][-3000:],
                                             "timed_out": baseline["execution"]["timed_out"]})
                if "debugger" in endpoints and executions and not container_hit.is_set() \
                        and deadline > time.monotonic() and not hit(executions):
                    debug_task = {"round": round_no, "case": ctx,
                                  "invariants": task["invariants"],
                                  "peer_hypotheses": hypotheses,
                                  "sanitizer_feedback": [],
                                  "debugger_workspace": str(runner.repo),
                                  "run_command": config.run, "targets": config.targets,
                                  "inputs": [{"name": r["candidate"],
                                              "path": str(runner.inputs / r["sha256"]),
                                              "target": r.get("target"),
                                              "command": shlex.join([v.replace("{input}", str(runner.inputs / r["sha256"])).replace("{workspace}", str(runner.repo)).replace("{target}", r.get("target") or "") for v in config.run]),
                                              "sanitizer": r["sanitizer"],
                                              "reachability": r.get("reachability"),
                                              "stderr": r["execution"]["stderr"][-2000:]}
                                             for r in executions[-4:]]}
                    if config.time_budget_seconds:
                        debug_task["deadline_monotonic"] = deadline
                    try:
                        debug_raw, debug_answers = collaborate("debugger", debug_task, Analysis, round_no, state(round_no))
                        debug = Analysis.model_validate(debug_raw)
                        rounds[-1]["debugger"] = debug.model_dump()
                        if debug_answers:
                            rounds[-1]["collaboration"]["debugger"] = debug_answers
                        prior_hypotheses.extend({**h.model_dump(), "id": "debugger:" + h.id}
                                                for h in debug.hypotheses)
                    except Exception as exc:
                        rounds[-1]["debugger_error"] = f"{type(exc).__name__}: {exc}"
                side = flush_side(round_no)
                (out / "progress.json").write_text(json.dumps({"completed_rounds": len(rounds),
                    "tested_inputs": len(seen), "last_round": round_no,
                    "remaining_seconds": max(0, int(deadline-time.monotonic()))
                    if config.time_budget_seconds else None}, indent=2))
                if hit(executions) or hit(side) or (baseline and baseline.get("confirmed")):
                    stop_reason = "confirmed"
                    break
                if stop_reason in ("time_budget", "confirmed"):
                    break
            fuzz_report = None
            if fuzz_future is not None:
                fuzz_scan_stop.set()
                fuzz_scan_thread.join()
                (fuzz_dir / "STOP").touch()
                try:
                    worker = fuzz_future.result(timeout=45)
                    fuzz_report = {"returncode": worker["returncode"], "timed_out": worker["timed_out"],
                                   "stderr_tail": worker["stderr"][-500:]}
                    if (fuzz_dir / "status.json").is_file():
                        fuzz_report.update(json.loads((fuzz_dir / "status.json").read_text()))
                except Exception as exc:
                    fuzz_report = {"error": f"{type(exc).__name__}: {exc}"[:300]}
                if stop_reason != "confirmed" and hit(collect_fuzz(len(rounds) + 1, final=True)):
                    stop_reason = "confirmed"
                rounds.extend(fuzz_rounds)
                if container_hit.is_set():
                    stop_reason = "confirmed"
                elif (fuzz_report.get("error") or fuzz_report.get("returncode") not in (0, None)) \
                        and stop_reason not in ("agent_failures", "usage_limit", "time_budget"):
                    stop_reason = "background_fuzz_failed"
            container_report = None
            if container_future is not None:
                container_scan_stop.set()
                container_scan_thread.join()
                rounds.extend(container_rounds)
                if container_hit.is_set():
                    stop_reason = "confirmed"
                (container_dir / "STOP").touch()          # the agent's watcher removes its container
                try:
                    container_report = ContainerResult.model_validate(container_future.result(timeout=120)).model_dump()
                except Exception as exc:
                    container_report = {"status": "error", "summary": f"{type(exc).__name__}: {exc}"}
                if stop_reason != "confirmed" and hit(collect_container(len(rounds) + 1, final=True)):
                    stop_reason = "confirmed"
            if stop_reason != "confirmed" and hit(flush_side(len(rounds) + 1)):
                stop_reason = "confirmed"
            if stop_reason == "round_limit" and deadline <= time.monotonic():
                stop_reason = "time_budget"
            all_confirmed = [r for rnd in rounds for r in rnd["executions"] if r.get("confirmed")]
            confirmed = [r for r in all_confirmed if related(r.get("relation") or {"relation": "unknown"})]
            unrelated = [r for r in all_confirmed if r not in confirmed]
            confirmed += [rnd["baseline"] for rnd in rounds
                          if rnd.get("baseline") and rnd["baseline"].get("confirmed")]
            verdict = ("sanitizer_failure_confirmed" if confirmed else
                       "inconclusive" if stop_reason in ("agent_failures", "usage_limit", "background_fuzz_failed") else
                       "unrelated_failure_only" if unrelated else "not_found_within_budget")
            report = {"verdict": verdict,
                      "run_id": bus.run_id, "original_crash": crash_evidence, "rounds": rounds,
                      "stop_reason": stop_reason, "elapsed_seconds": round(time.monotonic()-started, 2),
                      "confirmed_inputs": [r["sha256"] for r in confirmed],
                      "unrelated_confirmed_inputs": [r["sha256"] for r in unrelated],
                      "nlip": {"messages": dict(bus.stats), "sessions": conv.summary(),
                               "requests": broker.log, "open_questions": broker.open_questions,
                               "live_requests_used": router.used if router else 0},
                      **({"container": container_report} if container_report is not None else {}),
                      **({"background_fuzz": fuzz_report} if fuzz_report is not None else {})}
        except Exception as exc:
            report = {"verdict": "inconclusive", "reason": f"{type(exc).__name__}: {exc}",
                      "run_id": bus.run_id, "rounds": rounds,
                      "stop_reason": "time_budget" if config.time_budget_seconds and deadline <= time.monotonic()
                      else "error"}
        (out / "report.json").write_text(json.dumps(report, indent=2))
        return report
