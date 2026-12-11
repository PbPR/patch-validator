"""NLIP collaboration end to end: briefs, sessions with delta turns, peer/runner requests, live pv_ask."""
import json
import sys
import time
from pathlib import Path

import pytest

from patch_validator.agents import invoke
from patch_validator.collaboration import Conversations, brief
from patch_validator.models import AgentConfig, CaseConfig
from patch_validator.workflow import run

FAKE = r'''
import base64, json, os, shlex, subprocess, sys
log = sys.argv[1]
req = json.load(sys.stdin)
role, kind, task, sess = req["role"], req.get("kind", "task"), req["task"], req.get("session") or {}
entry = {"role": role, "kind": kind, "resume": sess.get("resume"), "turn": sess.get("turn"),
         "has_files": "files" in (task.get("case") or {}), "msg": req.get("coordinator_message", ""),
         "answers": bool(task.get("answers") or task.get("answers_from_peers")), "from": task.get("from")}
sid = sess.get("resume") or (f"{role}-session" if sess.get("persist") else None)
hyp = lambda name: {"id": name, "description": "type byte path", "target": "parser.c:12", "constraints": [],
                    "invariant_ids": [], "evidence": [{"source": "parser.c", "detail": "copy"}], "sanitizer": "ASan"}
if kind == "request":
    out = {"answer": f"{role}: any type byte other than A reaches the copy", "evidence": []}
elif role == "generator":
    out = {"summary": "probe type A", "candidates": [{"name": "type-A", "data_base64": base64.b64encode(b"A!123456").decode(),
           "hypothesis_ids": ["specification:alternate-type"], "rationale": "baseline"}], "requests": []}
elif role == "debugger":
    p = subprocess.run(shlex.split(os.environ["PV_ASK"]) + ["pattern", "Is the guard complete?"], capture_output=True, text=True)
    entry["live"] = p.stdout.strip()[:300] or p.stderr[-300:]
    out = {"summary": "asked pattern live", "hypotheses": [], "requests": []}
else:
    name = {"dependency": "copy-reachability", "specification": "alternate-type", "pattern": "narrow-guard"}[role]
    out = {"summary": role, "hypotheses": [hyp(name)], "requests": []}
    if role == "dependency" and not entry["answers"]:
        out["requests"] = [{"to": "specification", "ask": "Which type bytes reach the copy?"},
                           {"to": "runner", "ask": "type B should bypass the type-A-only guard",
                            "input_hex": b"B!123456".hex()},
                           "Is there a length field elsewhere?"]
if sid:
    out["_session"] = {"backend": "fake", "id": sid}
with open(log, "a") as f:
    f.write(json.dumps(entry) + "\n")
print(json.dumps(out))
'''


def test_agents_collaborate_over_nlip(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(root)
    fake, log = tmp_path / "fake.py", tmp_path / "calls.jsonl"
    fake.write_text(FAKE)
    config_path = root / "examples/case.json"
    config = CaseConfig.model_validate_json(config_path.read_text())
    config.rounds = 2
    for role in ("dependency", "specification", "pattern", "generator", "debugger"):
        config.agents[role] = AgentConfig(command=[sys.executable, str(fake), str(log)], timeout=120)
    report = run(config, config_path.parent, tmp_path / "run")
    calls = [json.loads(line) for line in log.read_text().splitlines()]

    # A runner request from the dependency agent found the crash; it was confirmed like any input.
    assert report["verdict"] == "sanitizer_failure_confirmed", report.get("reason")
    req_rounds = [r for r in report["rounds"] if r.get("source") == "requests"]
    assert req_rounds and req_rounds[0]["executions"][0]["confirmed"]
    assert req_rounds[0]["executions"][0]["candidate"].startswith("dependency-request")

    # Natural-language briefs reached the agents.
    assert all(c["msg"] for c in calls) and calls[0]["msg"].startswith("Round 1")

    # Peer request answered by specification; dependency got a follow-up turn in the same session
    # with only delta context (no source files) and the answers.
    assert any(c["role"] == "specification" and c["kind"] == "request" and c["from"] == "dependency" for c in calls)
    dep = [c for c in calls if c["role"] == "dependency"]
    assert dep[0]["resume"] is None and dep[1]["resume"] == "dependency-session"
    assert dep[1]["answers"] and not dep[1]["has_files"]

    # The debugger asked pattern live through the router (pv_ask) and got an answer.
    dbg = [c for c in calls if c["role"] == "debugger"]
    assert dbg and "any type byte" in dbg[0]["live"]
    assert report["nlip"]["live_requests_used"] == 1

    # Everything is in the NLIP trace with agent-to-agent conversations.
    trace = (tmp_path / "run/nlip.jsonl").read_text()
    run_id = report["run_id"]
    for conv in (f"{run_id}/dependency->specification", f"{run_id}/dependency->runner", f"{run_id}/debugger->pattern"):
        assert conv in trace, conv
    nl = report["nlip"]
    assert [r["to"] for r in nl["requests"]] == ["specification", "runner"]
    assert nl["open_questions"][0]["question"] == "Is there a length field elsewhere?"
    assert nl["sessions"]["dependency"]["turns"] == 2


def test_short_remaining_budget_does_not_start_agent_turns(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(root)
    config_path = root / "examples/case.json"
    config = CaseConfig.model_validate_json(config_path.read_text())
    config.time_budget_seconds = 1
    config.rounds = 100
    report = run(config, config_path.parent, tmp_path / "run")
    assert report["stop_reason"] == "time_budget"
    assert not any("agent_error" in item for item in report["rounds"])


def test_agent_starts_with_short_remaining_budget(tmp_path):
    marker = tmp_path / "started"
    agent = AgentConfig(command=[sys.executable, "-c",
                                 f"import json; open({str(marker)!r}, 'w').close(); "
                                 "print(json.dumps({'summary':'ok','hypotheses':[],'requests':[]}))"], timeout=630)
    assert invoke("dependency", agent, {"deadline_monotonic": time.monotonic() + 3}, tmp_path)["summary"] == "ok"
    assert marker.exists()


def test_peer_request_receives_the_same_run_deadline():
    bus = FakeBus()
    deadline = time.monotonic() + 300
    conv = Conversations(bus, {"targets": ["t"]}, [], enabled=True, nlip=None,
                         timeout_for=lambda _: 300, deadline=deadline)
    conv.ask("specification", "Check grammar", {"from": "dependency", "case": {"targets": ["t"]}},
             kind="request", sender="dependency")
    assert bus.sent[0][2]["deadline_monotonic"] == deadline


class FakeBus:
    def __init__(self, fail_resume=None):
        self.sent, self.fail_resume = [], fail_resume

    def ask(self, role, text, payload, **kw):
        self.sent.append((role, text, payload, kw))
        if self.fail_resume and payload["_session"]["resume"]:
            raise RuntimeError(self.fail_resume)
        return {"summary": "ok", "_session": {"backend": "fake", "id": payload["_session"]["resume"] or "s1"}}


def test_conversation_delta_and_resume_fallback():
    ctx = {"targets": ["t"], "poc_base64": "QQ==", "files": {"a.c": "x" * 1000}, "patch": "p"}
    feedback = [{"name": "i1"}]
    bus = FakeBus()
    conv = Conversations(bus, ctx, feedback, enabled=True, nlip=None, timeout_for=lambda r: 10)
    task = {"round": 1, "case": ctx, "sanitizer_feedback": [], "pattern_skill": {"docs": "big"}}
    conv.ask("pattern", "first", task)
    feedback.append({"name": "i2"})
    conv.ask("pattern", "second", {**task, "round": 2})
    first, second = bus.sent[0][2], bus.sent[1][2]
    assert first["case"]["files"] and first["pattern_skill"] and first["_session"]["persist"]
    assert second["_session"]["resume"] == "s1" and "files" not in second["case"] and "pattern_skill" not in second
    assert [f["name"] for f in second["sanitizer_feedback"]] == ["i2"]          # only the new feedback

    bad = FakeBus(fail_resume="pattern backend failed: rc=3: SESSION_RESUME_FAILED: No conversation found")
    conv2 = Conversations(bad, ctx, feedback, enabled=True, nlip=None, timeout_for=lambda r: 100)
    conv2.ask("pattern", "first", task)
    conv2.ask("pattern", "second", task)                                         # resume fails -> full resend
    assert bad.sent[-1][2]["_session"]["resume"] is None and bad.sent[-1][2]["case"]["files"]
    assert conv2.summary()["pattern"]["resume_failures"] == 1


def test_brief_reflects_run_state():
    text = brief("generator", 3, {"tested": 5, "related": [], "unrelated": ["GetPathComponent at utility.c:1322"],
                                  "untested_hypotheses": ["dependency:mpc-sibling"], "remaining_seconds": 900,
                                  "last_executions": [{"candidate": "x", "target": "mpc", "sanitizer": "MSan",
                                                       "confirmed": True, "relation": {"relation": "unrelated"}}],
                                  "open_questions": [{"from": "pattern", "question": "is rho checked?"}]})
    assert "Round 3" in text and "dependency:mpc-sibling" in text and "utility.c:1322" in text
    assert "15 min" in text and "is rho checked?" in text and "unrelated" in text


def test_other_errors_on_a_resumed_turn_are_not_retried():
    import pytest
    ctx = {"targets": ["t"], "poc_base64": "QQ==", "files": {"a.c": "x"}}
    bus = FakeBus(fail_resume="pattern backend failed: rc=1, timeout=True")
    conv = Conversations(bus, ctx, [], enabled=True, nlip=None, timeout_for=lambda r: 100)
    conv.ask("pattern", "first", {"case": ctx})
    with pytest.raises(RuntimeError, match="timeout"):
        conv.ask("pattern", "second", {"case": ctx})
    assert len(bus.sent) == 2 and conv.state("pattern").session == "s1"     # session kept, no second full turn


def test_timeout_resumes_the_same_claude_session_next_round():
    class TimeoutThenSuccess:
        def __init__(self):
            self.sent = []

        def ask(self, role, text, payload, **kw):
            self.sent.append((text, payload))
            if len(self.sent) == 1:
                raise RuntimeError("invariant backend failed: TimeoutError: claude turn exceeded 1s. "
                                   "SESSION_RESUMABLE:claude:118e4bf2-d9d0-44ee-bc1a-444c3bf10e2a")
            return {"summary": "done", "_session": {"backend": "claude", "id": payload["_session"]["resume"]}}

    bus = TimeoutThenSuccess()
    ctx = {"targets": ["t"], "files": {"a.c": "source"}}
    conv = Conversations(bus, ctx, [], enabled=True, nlip=None, timeout_for=lambda _: 10)
    with pytest.raises(RuntimeError, match="SESSION_RESUMABLE"):
        conv.ask("invariant", "derive invariant", {"case": ctx})
    assert conv.state("invariant").session == "118e4bf2-d9d0-44ee-bc1a-444c3bf10e2a"
    conv.ask("invariant", "derive invariant", {"case": ctx})
    text, payload = bus.sent[1]
    assert payload["_session"]["resume"] == conv.state("invariant").session
    assert "files" not in payload["case"] and "Continue the previous" in text
    assert conv.state("invariant").turns == 2 and not conv.state("invariant").timed_out


def test_a_peer_request_never_starts_a_session():
    ctx = {"targets": ["t"], "poc_base64": "QQ==", "files": {"a.c": "x"}, "patch": "p"}
    bus = FakeBus()
    conv = Conversations(bus, ctx, [], enabled=True, nlip=None, timeout_for=lambda r: 10)
    conv.ask("generator", "peer question", {"from": "dependency", "case": ctx}, kind="request", sender="dependency")
    assert bus.sent[0][2]["_session"]["persist"] is False and conv.state("generator").session is None
    conv.ask("generator", "first task", {"case": ctx})                       # first task: full case, new session
    assert bus.sent[1][2]["case"]["files"] and bus.sent[1][2]["_session"]["persist"] is True


def test_live_request_tokens_bind_sender_and_depth():
    import pytest
    from patch_validator.protocol import Router, envelope, post, request_packet
    conv = Conversations(FakeBus(), {}, [], enabled=True,
                         nlip={"router": "x", "run_id": "run", "targets": [], "ask_command": "pv"},
                         timeout_for=lambda r: 10)
    payload: dict = {}
    token = conv._attach_nlip(payload, "debugger", 0)
    assert conv._attach_nlip({}, "family", 0) is None                       # the judge gets no live requests
    seen = []
    with Router("run", lambda text, p: seen.append((p.sender, p.depth)) or {"answer": "ok"},
                senders={"debugger", "pattern"}, targets={"pattern"}, authorize=conv.authorize) as router:
        spoof_depth = request_packet("run", "debugger", "pattern", {"_token": token}, kind="request", depth=-50)
        post(router.url, envelope("q", spoof_depth), 10)
        assert seen == [("debugger", 1)]                                     # depth from the token, not the client
        impostor = request_packet("run", "pattern", "pattern", {"_token": token}, kind="request", depth=1)
        with pytest.raises(RuntimeError):
            post(router.url, envelope("q", impostor), 10)
        conv.tokens.clear()                                                  # turn finished
        with pytest.raises(RuntimeError, match="token"):
            post(router.url, envelope("q", request_packet("run", "debugger", "pattern", {"_token": token}, kind="request", depth=1)), 10)


def test_malformed_request_entries_do_not_invalidate_the_turn():
    from patch_validator.models import AgentRequest, Analysis
    a = Analysis.model_validate({"summary": "s", "hypotheses": [], "requests": [
        {"to": "family", "ask": "judge this"}, {"to": "runner", "ask": "x" * 5000}, {"to": "pattern", "ask": "ok?"}, "plain"]})
    assert isinstance(a.requests[2], AgentRequest) and a.requests[3] == "plain"
    assert all(isinstance(r, str) and r.startswith("unroutable") for r in a.requests[:2])
