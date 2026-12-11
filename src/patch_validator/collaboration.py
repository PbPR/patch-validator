"""How the agents collaborate over NLIP: conversations, natural-language briefs and requests.

Conversations  Each role keeps one backend session (Codex thread / Claude session) for the whole
               run, addressed by the NLIP conversation `<run_id>/<role>`. The first turn carries the
               full case; later turns carry only what changed (new feedback, current hypotheses,
               peers' answers), because the case is already in the session's history. A failed
               resume falls back to a fresh session with the full payload.
Briefs         The NLIP main message of every task is a natural-language instruction written for
               that role and round from the run's state (what was tried, what happened, what is
               open). It is the agent's `coordinator_message`, not a fixed label.
Requests       An agent's structured `requests` ({to, ask, ...}) are delivered as NLIP messages
               from that agent to the recipient (`<run_id>/<sender>-><recipient>`): to another role,
               which answers in its own session (PeerAnswer), or to the runner, which executes the
               input (a crash is confirmed and family-checked like any other). The answers go back
               to the requester in a follow-up turn of its conversation; requests made in a
               follow-up are answered at its next turn. Plain-string requests become open
               questions in every role's next brief.
"""
from __future__ import annotations

import json
import re
import threading
import time
import uuid
from dataclasses import dataclass, field

from .models import AgentRequest, PeerAnswer

# Roles that answer peers' requests. The family judge is excluded: its verdicts decide what counts, so
# other agents must not be able to talk to (or plant text in) its session.
PEER_ROLES = ("invariant", "dependency", "specification", "pattern", "generator", "debugger")
NO_LIVE_REQUESTS = ("family", "container", "fuzz_monitor")   # roles never given the pv_ask helper
RESUME_FAILED = "SESSION_RESUME_FAILED"       # marker llm_agent prints when a backend session is gone
RESUMABLE_TIMEOUT = re.compile(r"SESSION_RESUMABLE:(claude):([0-9a-fA-F-]{36})")


@dataclass
class RoleState:
    session: str | None = None
    backend: str | None = None
    turns: int = 0
    fed: int = 0                                  # feedback items already sent to this session
    pending: list = field(default_factory=list)   # peers' answers to deliver at the next turn
    lock: threading.Lock = field(default_factory=threading.Lock)
    resume_failures: int = 0
    timed_out: bool = False


class Conversations:
    """Per-role agent sessions on top of Bus.ask; builds full or delta payloads."""

    def __init__(self, bus, ctx: dict, feedback_log: list, *, enabled: bool, nlip: dict | None, timeout_for,
                 deadline: float | None = None):
        self.bus, self.ctx, self.feedback_log = bus, ctx, feedback_log
        self.enabled, self.nlip, self.timeout_for, self.deadline = enabled, nlip, timeout_for, deadline
        self.roles: dict[str, RoleState] = {}
        self.guard = threading.Lock()
        self.tokens: dict[str, tuple[str, int]] = {}    # live-request token -> (role, depth) while a turn runs

    def authorize(self, token: str | None, sender: str) -> int:
        """Router check: the token was minted for this sender's running turn; returns its request depth."""
        with self.guard:
            entry = self.tokens.get(token or "")
        if not entry or entry[0] != sender:
            raise ValueError("unknown or expired request token for this sender")
        return entry[1] + 1

    def _attach_nlip(self, payload: dict, role: str, depth: int) -> str | None:
        if not self.nlip or role in NO_LIVE_REQUESTS:
            return None
        token = uuid.uuid4().hex
        with self.guard:
            self.tokens[token] = (role, depth)
        payload["_nlip"] = {**self.nlip, "depth": depth, "token": token}
        return token

    def state(self, role: str) -> RoleState:
        with self.guard:
            return self.roles.setdefault(role, RoleState())

    def case_ref(self) -> dict:
        """What a continued session still needs from the case (the rest is in its history)."""
        ref = {k: self.ctx[k] for k in ("targets", "poc_base64", "patched_source_dir") if k in self.ctx}
        ref["note"] = "Case context (patch, source excerpts, original crash, PoC) is unchanged from your first turn."
        return ref

    def _delta(self, task: dict, st: RoleState) -> dict:
        out = dict(task)
        if "case" in out:
            out["case"] = self.case_ref()
        out.pop("pattern_skill", None)              # skill documents were sent in the first turn
        if "sanitizer_feedback" in out:
            out["sanitizer_feedback"] = self.feedback_log[st.fed:][-100:]
        return out

    def ask(self, role: str, instruction: str, task: dict, *, kind: str = "task", sender: str = "coordinator",
            depth: int = 0, timeout: float | None = None) -> dict:
        """One turn of `role`. Peer requests use the role's session only if it is idle."""
        st = self.state(role)
        timeout = timeout or self.timeout_for(role)
        locked = st.lock.acquire(blocking=(sender == "coordinator"))
        token = None
        try:
            # A request may continue a session but never start one: the first task turn must carry the full case.
            use_session = self.enabled and locked and (kind == "task" or st.session is not None)
            resume = st.session if use_session else None
            if resume and st.timed_out:
                instruction = ("Continue the previous timed-out analysis from the saved session. "
                               "Use what you already inspected and return the requested JSON promptly. "
                               + instruction)
            payload = self._delta(task, st) if resume else dict(task)
            if self.deadline is not None:
                payload["deadline_monotonic"] = self.deadline
            if kind == "task" and st.pending and locked:
                payload["answers_from_peers"] = st.pending
            if "sanitizer_feedback" in payload and not resume:
                payload["sanitizer_feedback"] = self.feedback_log[-100:]
            payload["_session"] = {"resume": resume, "persist": use_session and not resume,
                                   "turn": st.turns + 1, "kind": kind}
            token = self._attach_nlip(payload, role, depth)
            try:
                out = self.bus.ask(role, instruction, payload, timeout=timeout, sender=sender, kind=kind, depth=depth)
            except Exception as exc:
                recovered = RESUMABLE_TIMEOUT.search(str(exc)) if use_session else None
                if recovered:
                    st.backend, st.session = recovered.groups()
                    st.turns += 1
                    st.timed_out = True
                    raise
                # Only a session that no longer exists is retried; timeouts and bad output are real failures.
                if not resume or RESUME_FAILED not in str(exc):
                    raise
                st.session, st.resume_failures = None, st.resume_failures + 1
                st.timed_out = False
                retry_timeout = self.timeout_for(role)
                if retry_timeout < 30:
                    raise
                full = dict(task)
                if self.deadline is not None:
                    full["deadline_monotonic"] = self.deadline
                if "sanitizer_feedback" in full:
                    full["sanitizer_feedback"] = self.feedback_log[-100:]
                if kind == "task" and st.pending:
                    full["answers_from_peers"] = st.pending
                full["_session"] = {"resume": None, "persist": use_session, "turn": st.turns + 1, "kind": kind,
                                    "note": "previous session could not be resumed; full context resent"}
                self._attach_nlip(full, role, depth)
                out = self.bus.ask(role, instruction, full, timeout=retry_timeout, sender=sender, kind=kind, depth=depth)
            backend_session = out.pop("_session", None)
            if locked:
                if backend_session and use_session:
                    st.session, st.backend = backend_session.get("id"), backend_session.get("backend")
                st.turns += 1
                st.timed_out = False
                if kind == "task":
                    st.fed = len(self.feedback_log)
                    st.pending = []
            return out
        finally:
            if token:
                with self.guard:        # live requests are accepted only while the turn runs
                    self.tokens.pop(token, None)
            if locked:
                st.lock.release()

    def summary(self) -> dict:
        with self.guard:
            roles = list(self.roles.items())
        return {role: {"turns": st.turns, "session": st.session, "backend": st.backend,
                       "resume_failures": st.resume_failures} for role, st in roles}


class Broker:
    """Delivers agents' structured requests over NLIP and collects the answers."""

    def __init__(self, conversations: Conversations, run_request, *, enabled: bool, max_per_turn: int,
                 available: set[str]):
        self.conv, self.run_request = conversations, run_request
        self.enabled, self.max_per_turn, self.available = enabled, max_per_turn, available
        self.open_questions: list[dict] = []
        self.log: list[dict] = []
        self.lock = threading.Lock()

    def resolve(self, role: str, output: dict, round_no: int) -> list[dict]:
        """Answer `output.requests` of one turn; returns the answers (also recorded in self.log)."""
        answers = []
        structured = []
        for item in output.get("requests") or []:
            if isinstance(item, str):
                with self.lock:
                    self.open_questions.append({"from": role, "round": round_no, "question": item[:1000]})
            else:
                structured.append(AgentRequest.model_validate(item) if isinstance(item, dict) else item)
        if not self.enabled:
            return []
        for req in structured[: self.max_per_turn]:
            entry = {"from": role, "to": req.to, "ask": req.ask, "ref": req.ref, "round": round_no}
            if req.to == role or (req.to != "runner" and req.to not in self.available):
                entry["answer"] = {"error": f"{req.to} is not available to {role}"}
            else:
                try:
                    if req.to == "runner":
                        entry["answer"] = self.run_request(role, req.model_dump(), round_no)
                    else:
                        # Full case: a one-off answer needs it; a resumed session gets case_ref via _delta.
                        reply = self.conv.ask(req.to, req.ask, {"from": role, "ref": req.ref, "round": round_no,
                                                              "case": self.conv.ctx},
                                              kind="request", sender=role, depth=1)
                        entry["answer"] = PeerAnswer.model_validate(reply).model_dump()
                except Exception as exc:
                    entry["answer"] = {"error": f"{type(exc).__name__}: {str(exc)[:300]}"}
            answers.append(entry)
            with self.lock:
                self.log.append(entry)
        dropped = len(structured) - self.max_per_turn
        if dropped > 0:
            answers.append({"from": role, "note": f"{dropped} request(s) over the per-turn limit were not sent"})
        return answers

    def recent_questions(self, since_round: int) -> list[dict]:
        with self.lock:
            return [q for q in self.open_questions if q["round"] >= since_round][-10:]


def _short(execution: dict) -> str:
    rel = (execution.get("relation") or {}).get("relation")
    san = execution.get("sanitizer") or "no sanitizer report"
    tgt = execution.get("target") or "default target"
    tail = f", {rel}" if rel else ""
    conf = " (confirmed)" if execution.get("confirmed") else ""
    lost = execution.get("lost_baseline_checkpoints") or []
    lost_txt = f", lost checkpoints {','.join(lost)}" if lost else ""
    return f"{execution.get('candidate')} -> {tgt}: {san}{conf}{tail}{lost_txt}"


def brief(role: str, round_no: int, state: dict) -> str:
    """Natural-language instruction for one role's turn, written from the run's state."""
    minutes = state.get("remaining_seconds")
    lines = [f"Round {round_no}. Goal: a sanitizer failure of the original defect family that the patched program "
             f"still allows." + (f" About {int(minutes // 60)} min left." if minutes else "")]
    tested, related, unrelated = state.get("tested", 0), state.get("related", []), state.get("unrelated", [])
    if round_no == 1 and not tested:
        lines.append("Nothing has been tested yet.")
    else:
        lines.append(f"So far {tested} input(s) ran on the patched target; same-family confirmed crashes: {len(related)}; "
                     f"unrelated pre-existing crashes: {len(unrelated)}.")
    if unrelated:
        lines.append("Unrelated crashes (do not count, avoid these paths): " + "; ".join(sorted(set(unrelated)))[:600])
    last = state.get("last_executions") or []
    if last:
        lines.append("Last results: " + " | ".join(_short(e) for e in last[-6:]))
    untested = state.get("untested_hypotheses") or []
    tried = state.get("tried_hypotheses") or []
    clones = [c["file"] for c in state.get("clone_candidates") or []]
    focus = {
        "invariant": ("Derive the safety invariants the patch intends." if round_no == 1 else
                      "Refine the invariants: inputs built to violate them did not produce a same-family crash; "
                      "check whether an invariant is wrong, too narrow, or its protected operation was never reached."),
        "dependency": ("Trace input-controlled paths to the protected operations, including unpatched sibling copies"
                       + (f" (clone candidates: {', '.join(clones[:5])})" if clones else "") + ".")
                      + (f" Hypotheses already tried without a same-family crash: {', '.join(tried[-8:])}; propose different paths."
                         if tried else ""),
        "specification": "Give the input grammar and field constraints needed to reach the protected operations"
                         + (f"; most needed for: {', '.join(untested[:6])}." if untested else "."),
        "pattern": "Rebuild the defect chain and judge whether the patch's guard covers every consumer and route"
                   + ("; re-check it against the results above." if last else "."),
        "generator": ("Build inputs for these hypotheses, highest priority first: " + ", ".join(untested[:8]) + "."
                      if untested else "Build inputs for the shared hypotheses.")
                     + (" Do not repeat inputs that already ran; repair the ones that lost checkpoints." if last else ""),
        "debugger": "Rerun the latest inputs, find where each diverged from the intended path (or why a crash is "
                    "unrelated), and say concretely what the next inputs must change.",
        "family": "Judge whether this crash is the original defect family or an unrelated pre-existing bug.",
    }.get(role, "")
    if focus:
        lines.append(focus)
    questions = state.get("open_questions") or []
    if questions:
        lines.append("Open questions from the team: " + " | ".join(f"{q['from']}: {q['question']}" for q in questions[-5:]))
    if state.get("extra"):
        lines.append(state["extra"])
    return "\n".join(lines)


def answers_message(answers: list[dict]) -> str:
    parts = []
    for a in answers:
        if "to" not in a:
            parts.append(a.get("note", ""))
            continue
        ans = a.get("answer") or {}
        text = ans.get("answer") or ans.get("error") or json.dumps(
            {k: ans.get(k) for k in ("sanitizer", "reproduced", "confirmed", "relation") if k in ans})
        parts.append(f"{a['to']} answered your request \"{a['ask'][:120]}\": {str(text)[:600]}")
    return ("Answers to your requests arrived:\n- " + "\n- ".join(parts) +
            "\nRevise your output if they change it; otherwise return it again. Same output_schema.")


def timeout_until(deadline: float, base: float) -> float:
    return max(1.0, min(base, deadline - time.monotonic()))
