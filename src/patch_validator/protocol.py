"""NLIP messaging between the coordinator and the agents, and between agents.

Every message is an official NLIP envelope (nlip_sdk): the main message is natural-language text
(the instruction or question the recipient acts on), a `patch-validator/2` JSON submessage carries
the structured payload, and the NLIP conversation token names the conversation the message
belongs to. Conversations:
  <run_id>/<role>               coordinator <-> one role's persistent agent session
  <run_id>/<sender>-><recipient>  a direct request from one agent to another (or to the runner)

`kind` is task / result (coordinator <-> agent), request / answer (agent -> agent, routed by the
Router, which enforces the run id, the allowed targets, a depth limit and a per-run budget).
This is a local research HTTP transport, not a claim of full ECMA-431/434 conformance.
"""
from __future__ import annotations

import inspect
import json
import threading
import time
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from nlip_sdk.nlip import NLIP_Factory, NLIP_Message
from pydantic import BaseModel, ConfigDict

SCHEMA = "patch-validator/2"
MAX_MESSAGE = 8 * 1024 * 1024
KINDS = ("task", "result", "request", "answer")


class Packet(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: str
    run_id: str
    conversation_id: str
    request_id: str
    sender: str
    recipient: str
    kind: str
    payload: dict
    depth: int = 0
    in_reply_to: str | None = None


@dataclass
class Delivery:
    """What a handler receives besides the payload: the natural-language text and the envelope."""
    instruction: str
    packet: Packet


def envelope(text: str, packet: Packet) -> NLIP_Message:
    message = NLIP_Factory.create_text(text)
    message.add_json(packet.model_dump(), label=SCHEMA)
    message.add_conversation_token(packet.conversation_id)
    return message


def unpack(raw: bytes) -> tuple[NLIP_Message, Packet]:
    message = NLIP_Message.model_validate_json(raw)
    packets = message.extract_field_list("structured", "JSON", SCHEMA)
    if len(packets) != 1:
        raise ValueError(f"expected one {SCHEMA} payload")
    packet = Packet.model_validate(packets[0])
    if packet.schema_version != SCHEMA:
        raise ValueError("unsupported application schema")
    if message.extract_conversation_token() != packet.conversation_id:
        raise ValueError("conversation token does not match conversation_id")
    if not packet.conversation_id.startswith(packet.run_id + "/"):
        raise ValueError("conversation does not belong to this run")
    if packet.kind not in KINDS:
        raise ValueError(f"unknown message kind {packet.kind!r}")
    if message.format != "text" or not isinstance(message.content, str) or not message.content.strip():
        raise ValueError("expected a natural-language main message")
    return message, packet


def _accepts_delivery(handler) -> bool:
    try:
        params = inspect.signature(handler).parameters.values()
    except (TypeError, ValueError):
        return False
    return sum(p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD) for p in params) >= 2 or \
        any(p.kind == p.VAR_POSITIONAL for p in params)


def _reply_text(role: str, result: dict) -> str:
    text = result.get("summary") or result.get("answer") or result.get("reason") or ""
    return str(text)[:4000] or f"{role} completed the task."


class _Server:
    """HTTP endpoint that receives one NLIP message per POST and replies with one."""

    def __init__(self, name: str, respond, host="127.0.0.1", port=0):
        class HTTPHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                if self.path != "/nlip":
                    self.send_error(404)
                    return
                try:
                    size = int(self.headers.get("Content-Length", "0"))
                    if not 0 < size <= MAX_MESSAGE:
                        raise ValueError("invalid message size")
                    message, packet = unpack(self.rfile.read(size))
                    data = respond(message, packet).to_json().encode()
                    if len(data) > MAX_MESSAGE:
                        raise ValueError("response exceeds message limit")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except Exception as exc:
                    # No backend stdout, prompts, credentials or stack traces over HTTP.
                    data = json.dumps({"error": str(exc)[:300]}).encode()
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)

            def log_message(self, *_):
                pass

        self.name = name
        self.server = ThreadingHTTPServer((host, port), HTTPHandler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.url = f"http://{host}:{self.server.server_port}/nlip"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


class AgentServer(_Server):
    """One role's endpoint. `handler(payload)` or `handler(payload, delivery)` returns the result payload."""

    def __init__(self, role: str, handler, host="127.0.0.1", port=0, run_id: str | None = None):
        rich = _accepts_delivery(handler)

        def respond(message: NLIP_Message, packet: Packet) -> NLIP_Message:
            if packet.recipient != role:
                raise ValueError("wrong agent recipient")
            if run_id is not None and packet.run_id != run_id:
                raise ValueError("message from another run")
            result = handler(packet.payload, Delivery(message.content, packet)) if rich else handler(packet.payload)
            reply = packet.model_copy(update={
                "sender": role, "recipient": packet.sender, "payload": result,
                "kind": "answer" if packet.kind == "request" else "result",
                "in_reply_to": packet.request_id,
            })
            return envelope(_reply_text(role, result), reply)
        super().__init__(role, respond, host, port)


class Router(_Server):
    """Relays an agent's direct request to another agent (or the runner) and returns the answer.

    `route(instruction, packet) -> payload` performs the delivery (normally Bus.ask with the
    original sender). Requests are refused unless they belong to this run, come from a known
    agent, target an allowed recipient other than the sender, stay within `max_depth` (an agent
    answering a request cannot start another chain) and within the per-run budget.
    """

    def __init__(self, run_id: str, route, *, senders: set[str], targets: set[str],
                 max_depth: int = 1, budget: int = 40, authorize=None, host="127.0.0.1", port=0):
        self.used = 0
        self.lock = threading.Lock()

        def respond(message: NLIP_Message, packet: Packet) -> NLIP_Message:
            if packet.run_id != run_id:
                raise ValueError("request from another run")
            if packet.kind != "request":
                raise ValueError("the router only relays agent requests")
            if packet.sender not in senders:
                raise ValueError(f"unknown sender {packet.sender!r}")
            if packet.recipient not in targets or packet.recipient == packet.sender:
                raise ValueError(f"{packet.sender} may not send requests to {packet.recipient!r}; "
                                 f"allowed: {', '.join(sorted(targets - {packet.sender}))}")
            if authorize is not None:       # identity and depth come from the coordinator, not the client
                depth = authorize(packet.payload.get("_token"), packet.sender)
                packet = packet.model_copy(update={"depth": depth})
            if not 1 <= packet.depth <= max_depth:
                raise ValueError("request depth limit reached (an answering agent cannot start new requests)")
            with self.lock:
                if self.used >= budget:
                    raise ValueError("per-run budget of direct requests exhausted")
                self.used += 1
            result = route(message.content, packet)
            reply = packet.model_copy(update={
                "sender": packet.recipient, "recipient": packet.sender, "kind": "answer",
                "payload": result, "in_reply_to": packet.request_id,
            })
            return envelope(_reply_text(packet.recipient, result), reply)
        super().__init__("router", respond, host, port)


def post(url: str, message: NLIP_Message, timeout: float) -> tuple[NLIP_Message, Packet]:
    data = message.to_json().encode()
    if len(data) > MAX_MESSAGE:
        raise ValueError("request exceeds message limit")
    try:
        with urlopen(Request(url, data=data, headers={"Content-Type": "application/json"}), timeout=timeout) as response:
            raw = response.read(MAX_MESSAGE + 1)
    except HTTPError as exc:
        detail = exc.read(1000).decode(errors="replace")
        raise RuntimeError(f"HTTP {exc.code}: {detail}") from None
    if len(raw) > MAX_MESSAGE:
        raise ValueError("response exceeds message limit")
    return unpack(raw)


def request_packet(run_id: str, sender: str, recipient: str, payload: dict, *, kind: str = "task",
                   conversation_id: str | None = None, depth: int = 0) -> Packet:
    if conversation_id is None:
        conversation_id = f"{run_id}/{recipient}" if sender == "coordinator" else f"{run_id}/{sender}->{recipient}"
    return Packet(schema_version=SCHEMA, run_id=run_id, conversation_id=conversation_id,
                  request_id=uuid.uuid4().hex, sender=sender, recipient=recipient, kind=kind,
                  payload=payload, depth=depth)


class Bus:
    """Sends NLIP messages to agent endpoints and records every message in the trace."""

    def __init__(self, endpoints: dict[str, str], trace: Path, run_id: str, deadline: float | None = None):
        self.endpoints, self.trace, self.run_id, self.deadline = endpoints, trace, run_id, deadline
        self.lock = threading.Lock()
        self.stats: dict[str, int] = {}

    def log(self, **event):
        with self.lock, self.trace.open("a") as stream:
            stream.write(json.dumps(event) + "\n")
            key = event["direction"] + (":" + event["kind"] if event.get("kind") else "")
            self.stats[key] = self.stats.get(key, 0) + 1

    def ask(self, recipient: str, instruction: str, payload: dict, *, timeout=240, sender: str = "coordinator",
            kind: str = "task", conversation_id: str | None = None, depth: int = 0) -> dict:
        if self.deadline is not None:
            timeout = min(timeout, self.deadline - time.monotonic())
            if timeout <= 0:
                raise TimeoutError("time budget exhausted before NLIP request started")
        packet = request_packet(self.run_id, sender, recipient, payload, kind=kind,
                                conversation_id=conversation_id, depth=depth)
        message = envelope(instruction, packet)
        self.log(direction="request", kind=kind, message=message.to_dict())
        try:
            reply, result = post(self.endpoints[recipient], message, timeout)
            expected = "answer" if kind == "request" else "result"
            if (result.in_reply_to != packet.request_id or result.run_id != self.run_id
                    or result.conversation_id != packet.conversation_id
                    or result.sender != recipient or result.recipient != sender or result.kind != expected):
                raise ValueError("response correlation mismatch")
            self.log(direction="response", kind=result.kind, message=reply.to_dict())
            return result.payload
        except Exception as exc:
            if isinstance(exc, RuntimeError) and str(exc).startswith("HTTP "):
                exc = RuntimeError(f"agent {recipient} returned {exc}")
            self.log(direction="error", kind=kind, recipient=recipient, sender=sender,
                     request_id=packet.request_id, error=str(exc)[:500])
            raise exc
