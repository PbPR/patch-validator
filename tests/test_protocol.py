import pytest

from patch_validator.protocol import AgentServer, Bus, Packet, Router, envelope, post, request_packet, unpack


def test_nlip_exchange_and_correlation(tmp_path):
    with AgentServer("dependency", lambda payload: {"summary": "found", "value": payload["value"]}) as server:
        bus = Bus({"dependency": server.url}, tmp_path / "trace.jsonl", "run-1")
        assert bus.ask("dependency", "Find a path", {"value": 7}) == {"summary": "found", "value": 7}
    trace = (tmp_path / "trace.jsonl").read_text().splitlines()
    assert len(trace) == 2
    assert '"format": "structured"' in trace[0]
    assert '"subformat": "conversation"' in trace[0]
    assert '"run-1/dependency"' in trace[0]                 # per-role conversation token


def test_handler_receives_natural_language_message_and_kind(tmp_path):
    seen = {}

    def handler(payload, delivery):
        seen.update(text=delivery.instruction, kind=delivery.packet.kind, sender=delivery.packet.sender,
                    conv=delivery.packet.conversation_id)
        return {"answer": "yes"}
    with AgentServer("pattern", handler) as server:
        bus = Bus({"pattern": server.url}, tmp_path / "t.jsonl", "r")
        assert bus.ask("pattern", "Is the guard complete?", {}, sender="debugger", kind="request") == {"answer": "yes"}
    assert seen == {"text": "Is the guard complete?", "kind": "request", "sender": "debugger", "conv": "r/debugger->pattern"}


def test_reject_mismatched_conversation():
    packet = request_packet("one", "x", "y", {})
    msg = envelope("hello", packet)
    msg.submessages[-1].content = "one/other"
    with pytest.raises(ValueError, match="conversation"):
        unpack(msg.to_json().encode())
    foreign = Packet(**{**packet.model_dump(), "conversation_id": "two/y"})
    with pytest.raises(ValueError, match="run"):
        unpack(envelope("hello", foreign).to_json().encode())


def test_router_enforces_targets_depth_and_budget():
    calls = []
    route = lambda text, packet: calls.append((text, packet.sender, packet.recipient)) or {"answer": "ok"}
    with Router("run", route, senders={"debugger", "pattern"}, targets={"pattern", "runner"}, budget=2) as router:
        ok = request_packet("run", "debugger", "pattern", {}, kind="request", depth=1)
        _, ans = post(router.url, envelope("q1", ok), 10)
        assert ans.kind == "answer" and ans.in_reply_to == ok.request_id and ans.payload == {"answer": "ok"}
        for bad, why in [(request_packet("run", "debugger", "family", {}, kind="request", depth=1), "may not"),
                         (request_packet("run", "pattern", "pattern", {}, kind="request", depth=1), "may not"),
                         (request_packet("run", "debugger", "pattern", {}, kind="request", depth=2), "depth"),
                         (request_packet("run", "stranger", "pattern", {}, kind="request", depth=1), "sender"),
                         (request_packet("run", "debugger", "pattern", {}, kind="task", depth=1), "only relays")]:
            with pytest.raises(RuntimeError, match=why):
                post(router.url, envelope("q", bad), 10)
        post(router.url, envelope("q2", request_packet("run", "debugger", "runner", {}, kind="request", depth=1)), 10)
        with pytest.raises(RuntimeError, match="budget"):
            post(router.url, envelope("q3", request_packet("run", "debugger", "pattern", {}, kind="request", depth=1)), 10)
    assert calls == [("q1", "debugger", "pattern"), ("q2", "debugger", "runner")]
