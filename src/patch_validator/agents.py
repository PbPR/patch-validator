"""Role-specific prompts. Each agent is a separate NLIP endpoint."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from .models import AgentConfig, Analysis, ContainerResult, FamilyVerdict, FuzzMonitorResult, Generation, InvariantResult, PeerAnswer
from .process import execute

ROLE_INSTRUCTIONS = {
    "dependency": "Use task.invariants as the safety conditions to test. Trace input-controlled values and the protected operations. Search sibling paths that perform the same operation without an equivalent guard, compare guard order, and show how an input reaches each path. Search the WHOLE patched tree, not only the patched files: the same defect is often copy-pasted into other functions or files (sibling format readers/coders, duplicated header parsers). Start from task.case.clone_candidates (unpatched files sharing code with the patched hunks) and rg for the patched variable/struct names and API sequence. For every clone the patch leaves unfixed, emit a separate hypothesis whose target is the file:line of that clone and say which fuzzer in task.case.targets parses input reaching it. Provide checkpoints for entry, guard, and sink when source locations are available. Cite the invariant ID and source evidence. Treat hypotheses as tests, not proven crashes.",
    "specification": "Use task.invariants to derive input grammar and field relationships needed to reach each protected operation. Propose structurally valid paths and boundary values that could violate those conditions. Cite the invariant ID and source or specification evidence. Return testable constraints, not a semantic-correctness verdict.",
    "pattern": "Apply task.pattern_skill when supplied. Read its SKILL.md, axes, rules, pattern references, and verdict schema from task.pattern_skill.documents. Rebuild the original defect chain from case.original_crash before judging the patch. Do not consult ground truth, later commits, or web sources. Fill pattern_verdict using the skill schema, adapted into this agent's output_schema; cite source locations and skill rules in each hypothesis's evidence. Emit a hypothesis only for a concrete testable residual path, not merely because a location pattern was flagged. Include sibling clones: unpatched code elsewhere in the tree (see task.case.clone_candidates, then rg) that repeats the original producer/consumer chain; each unfixed clone is a residual path. If the original crash was not captured, do not assert a skill verdict. If no skill is supplied, use case.failure_db if present; otherwise return no pattern match.",
    "generator": "Produce concrete byte inputs targeting the supplied hypotheses, including sibling paths when proposed. Use the supplied source, PoC, hypothesis constraints, and reachability feedback as evidence. Choose seed edits when the PoC provides a useful structure; construct a new input when the desired path requires another structure. State which source-derived branch and data conditions each input is intended to satisfy. Do not assume a candidate reaches the target until the runner confirms it. Use failed checkpoint feedback to repair the next candidate. Return exact bytes, never shell commands. When case.targets lists several fuzzers, set each candidate's target to the one whose parser should receive that input. Give sibling-clone hypotheses (unfixed copies of the defect in another function/file) at least one candidate per round until one is tested, built in the format and sent to the target that reaches that clone.",
    "debugger": "Directly rerun selected generated inputs against the patched sanitizer target, inspect relevant source and execution output, and report what you observed. Distinguish a path that was reached from one merely suspected. Propose specific next inputs and cite command output or source. Do not claim a crash without a sanitizer diagnostic.",
    "family": "Decide whether task.new_crash, a sanitizer failure confirmed on the PATCHED target, is the same defect family as the original crash (task.case.original_crash), without ground truth. Read the patched source tree with read-only shell commands. Reconstruct each root cause: the bad state (uninitialized value, out-of-bounds index, freed object, overflowed integer) and the code that produces it, not just the crash frame. same_family: the same root cause reached by another path, a residual variant the patch failed to close, or a sibling, i.e. the same defect copied into another function or file (same producer pattern, same variable or struct, same missing initialization or check), even when the crashing function and file differ. unrelated: a different producer of the bad state whose fix would be independent of the original bug (a pre-existing, separate defect). task.heuristic is a stack-frame comparison that already said unrelated; it is not decisive. Cite file:line evidence for both root causes.",
    "container": "You run inside the ARVO container with every tool (examples/container_agent.py writes the full prompt).",
    "fuzz_monitor": "Briefly read a newly confirmed sanitizer artifact from the parallel ARVO fuzzer. Summarize the crash site and one next test for the analysis agents. Do not decide whether it counts: the independent runner and family judge own that decision. Do not perform a broad source audit.",
    "invariant": "Before any vulnerability hunt, derive the safety invariant intended by the patch diff. Use case.focus_files and the full patch. State each invariant as a property of the protected operation that also applies to analogous call sites, rather than restating the new guard or a format-specific constant. For example, identify what must be checked before reading an input-derived length, or what allocation/termination condition must hold before a string consumer. Then separately cite the patch and source that reveal this property, and list assumptions. Trace producer-to-consumer code; C strlen excludes the terminating NUL. Do not propose candidate inputs or claim a bypass in this phase. Return one or more explicit invariants.",
}


def _schema(role: str, kind: str = "task"):
    if kind == "request":
        return PeerAnswer
    return {"generator": Generation, "invariant": InvariantResult, "family": FamilyVerdict,
            "container": ContainerResult, "fuzz_monitor": FuzzMonitorResult}.get(role, Analysis)


COLLABORATION = (
    "You are one agent in a team that talks over NLIP. coordinator_message is the coordinator's instruction for "
    "this turn: act on it. To get something from another agent, put a structured entry in your output's requests "
    "list: {\"to\": <role>, \"ask\": <question>} for invariant, dependency, specification, pattern, generator "
    "or debugger (they answer from their own session and expertise, read-only), or {\"to\": \"runner\", \"ask\": "
    "<why>, \"input_hex\": <bytes>, \"target\": <fuzzer>} to have an input executed on the patched target. "
    "The answers arrive in your next turn of this same conversation, and you may then revise your output. "
    "Ask only what changes your result; plain-string requests are treated as open questions for the team."
)


def invoke(role: str, config: AgentConfig, payload: dict, cwd: Path | None = None, *,
           instruction: str | None = None, kind: str = "task") -> dict:
    """Run one agent turn. payload may carry `_session` (resume an earlier conversation) and `_nlip`
    (router coordinates for live direct requests); the result may carry `_session` back."""
    payload = dict(payload)
    session = payload.pop("_session", None)
    nlip = payload.pop("_nlip", None)
    schema = _schema(role, kind)
    prompt = {
        "role": role,
        "kind": kind,
        "coordinator_message": instruction or "",
        "instruction": ROLE_INSTRUCTIONS[role] + " Use case.original_crash, when captured, to identify the original sanitizer sink and bad state. An original-version crash is not evidence of a fault in the patched version.",
        "collaboration": COLLABORATION if role != "container" else "",
        "session": session or {},
        "task": payload,
        "output_schema": schema.model_json_schema(),
        "rule": "Print exactly one JSON object matching output_schema. Cite real evidence. Empty lists are allowed when evidence is insufficient.",
    }
    if kind == "request":
        prompt["instruction"] = (f"Another agent ({payload.get('from', 'a peer')}) sends you a direct request: "
                                 "coordinator_message is its question. Answer it from your role "
                                 f"({ROLE_INSTRUCTIONS[role][:300]}...) and your session's knowledge; read the source if needed. "
                                 "Be concrete and cite file:line evidence.")
    env = None
    if nlip:
        env = dict(os.environ, PV_ROUTER_URL=nlip["router"], PV_RUN_ID=nlip["run_id"], PV_ROLE=role,
                   PV_DEPTH=str(nlip.get("depth", 0) + 1), PV_TARGETS=",".join(nlip.get("targets", [])),
                   PV_ASK=nlip["ask_command"], PV_TOKEN=nlip.get("token", ""))
        prompt["live_requests"] = (
            f"You can also ask during your turn, if your shell can reach 127.0.0.1: `{nlip['ask_command']} <role|runner> "
            "\"<question>\" [--input-file F --target T]` prints the answer (JSON). Use it sparingly; it shares a per-run budget.")
    remaining = (payload["deadline_monotonic"] - time.monotonic()
                 if "deadline_monotonic" in payload else config.timeout)
    if remaining <= 0:
        raise TimeoutError("time budget exhausted before agent turn started")
    result = execute(config.command, cwd=cwd or Path.cwd(), timeout=min(config.timeout, remaining),
                     stdin=json.dumps(prompt), env=env,
                     category="container_agent" if role == "container" else "agent")
    if result["timed_out"] or result["returncode"] != 0 or result["output_truncated"]:
        tail = (result["stderr"].strip().splitlines() or [""])[-1][:400]
        raise RuntimeError(f"{role} backend failed: rc={result['returncode']}, timeout={result['timed_out']}: {tail}")
    try:
        raw = json.loads(result["stdout"])
        backend_session = raw.pop("_session", None) if isinstance(raw, dict) else None
        if isinstance(raw, dict):           # models sometimes echo the request envelope's own keys back
            for key in ("role", "kind"):
                if key not in schema.model_fields:
                    raw.pop(key, None)
        model = schema.model_validate(raw)
    except Exception as exc:
        raise ValueError(f"{role} backend returned invalid JSON: {exc}") from exc
    out = model.model_dump()
    if backend_session:
        out["_session"] = backend_session
    return out
