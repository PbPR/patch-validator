from __future__ import annotations

import base64
import binascii
import json
from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator

ROLES = ("dependency", "specification", "pattern", "generator", "debugger", "invariant", "family", "container", "fuzz_monitor")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


REQUEST_TARGETS = ("runner", "invariant", "dependency", "specification", "pattern", "generator", "debugger")


class AgentRequest(StrictModel):
    """A direct request to another agent (or the runner), sent over NLIP by the coordinator's router.

    to=runner executes input_hex on the patched target (counts as a tested input; a crash is
    confirmed and family-checked like any other). Any other role answers `ask` in natural language.
    The answers come back to the requester in a follow-up turn of the same conversation.
    """
    to: Literal["runner", "invariant", "dependency", "specification", "pattern", "generator", "debugger"]
    ask: str = Field(min_length=1, max_length=4000, description="The question or what to run and why")
    input_hex: str | None = Field(default=None, max_length=8192, description="to=runner: the input bytes as hex")
    target: str | None = Field(default=None, description="to=runner: one of case.targets")
    ref: str | None = Field(default=None, description="Hypothesis or input this request is about")


def _lenient_requests(value):
    """A malformed request entry is kept as an open question instead of invalidating the whole turn."""
    if not isinstance(value, list):
        return []
    out = []
    for item in value[:8]:
        if isinstance(item, (str, AgentRequest)):
            out.append(item[:4000] if isinstance(item, str) else item)
            continue
        try:
            out.append(AgentRequest.model_validate(item))
        except Exception:
            out.append(("unroutable request: " + json.dumps(item, default=str))[:4000])
    return out


Requests = Annotated[list[str | AgentRequest], BeforeValidator(_lenient_requests)]


class Evidence(StrictModel):
    source: str
    detail: str


class Checkpoint(StrictModel):
    label: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,39}$")
    location: str = Field(min_length=1, max_length=160,
                          description="GDB function name or source file:line")
    purpose: str
    expected_text: str = Field(min_length=1, description="Exact token expected on the source line")


class Hypothesis(StrictModel):
    id: str = Field(min_length=1)
    description: str = Field(min_length=1)
    target: str = Field(min_length=1, description="Source file:line or function")
    constraints: list[str]
    invariant_ids: list[str] = Field(default_factory=list)
    evidence: list[Evidence] = Field(min_length=1)
    checkpoints: list[Checkpoint] = Field(default_factory=list, max_length=6)
    sanitizer: Literal["ASan", "MSan", "UBSan", "either"] = "either"


class PatternChain(StrictModel):
    sink: str
    bad_state: str
    producer: str
    producer_certain: bool | None = None
    routes: list[str] = Field(default_factory=list)
    other_consumers: list[str] = Field(default_factory=list)


class PatternMechanism(StrictModel):
    id: str
    where: str
    what: str
    location: list[Literal["consumer", "consequence", "route_gate"]]
    witness: str | None = None
    condition: Literal["general", "narrow", "poc_keyed", "poc_layout", "poc_fitted"]
    condition_origin: str | None = None
    falsifier: str | None = None
    sibling_ambiguity: bool = False


class PatternAnswer(StrictModel):
    answer: Literal["yes", "no", "uncertain"]
    mechanisms: list[str]
    reason: str | None = None


class PatternVerdict(StrictModel):
    pattern: str
    no_functional_fix: bool = False
    chain: PatternChain
    mechanisms: list[PatternMechanism]
    ignored: list[str] = Field(default_factory=list)
    answers: dict[str, PatternAnswer]
    suspected_residual: str | None = None


class Analysis(StrictModel):
    summary: str
    hypotheses: list[Hypothesis] = Field(max_length=20)
    requests: Requests = Field(default_factory=list, max_length=8)
    pattern_verdict: PatternVerdict | None = None


class PatchInvariant(StrictModel):
    id: str = Field(min_length=1)
    condition: str = Field(min_length=1, description="Safety condition the patch intends to enforce")
    protected_operation: str = Field(min_length=1)
    scope: str = Field(min_length=1, description="Function or source region")
    assumptions: list[str] = Field(default_factory=list)
    evidence: list[Evidence] = Field(min_length=1)


class InvariantResult(StrictModel):
    summary: str
    invariants: list[PatchInvariant] = Field(min_length=1, max_length=10)
    requests: Requests = Field(default_factory=list, max_length=8)


class FamilyVerdict(StrictModel):
    """Root-cause judgement: is a new patched-target crash the original defect (or a sibling of it)?"""
    relation: Literal["same_family", "unrelated"]
    original_root_cause: str = Field(min_length=1, description="Bad state and the code that produces it, for the original crash")
    new_root_cause: str = Field(min_length=1, description="Bad state and the code that produces it, for the new crash")
    sibling: bool = Field(default=False, description="New crash is the same defect copied into another function/file")
    reason: str = Field(min_length=1)
    evidence: list[Evidence] = Field(min_length=1)


class ContainerResult(BaseModel):
    """Final report of the in-container agent; its inputs are collected from the shared directory."""
    model_config = ConfigDict(extra="ignore")
    summary: str
    findings: list[str] = Field(default_factory=list)
    inputs: list[str] = Field(default_factory=list)
    status: str = "completed"


class PeerAnswer(StrictModel):
    """An agent's answer to another agent's direct request."""
    answer: str = Field(min_length=1)
    evidence: list[Evidence] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=5)


class Candidate(StrictModel):
    name: str = Field(min_length=1, max_length=100)
    data_base64: str = Field(max_length=1_400_000)
    hypothesis_ids: list[str] = Field(min_length=1)
    rationale: str
    target: str | None = Field(default=None, description="One of task.case.targets; default target when omitted")

    @field_validator("data_base64")
    @classmethod
    def valid_bytes(cls, value: str) -> str:
        try:
            data = base64.b64decode(value, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("candidate must contain valid base64") from exc
        if len(data) > 1_048_576:
            raise ValueError("candidate exceeds 1 MiB")
        return value


class Generation(StrictModel):
    summary: str
    candidates: list[Candidate] = Field(max_length=32)
    requests: Requests = Field(default_factory=list, max_length=8)
    invalid_candidates: list[dict] = Field(default_factory=list)


class FuzzMonitorResult(StrictModel):
    summary: str
    next_test: str = ""


class AgentConfig(StrictModel):
    command: list[str] = Field(min_length=1)
    timeout: int = Field(default=180, ge=1, le=86400)


class CaseConfig(StrictModel):
    source_dir: str
    patch: str
    poc: str
    source_files: list[str] = Field(default_factory=list)
    specification_files: list[str] = Field(default_factory=list)
    failure_db: str | None = None
    pattern_skill_dir: str | None = None
    build: list[str] = Field(min_length=1)
    run: list[str] = Field(min_length=1, description="may contain {input}, {workspace}, {target}")
    targets: list[str] = Field(default_factory=list, description="runnable targets (fuzzers); first is the default")
    vulnerable_run: list[str] | None = None
    probe_binary: str | None = None
    probe_timeout: int = Field(default=30, ge=1)
    agents: dict[str, AgentConfig] = Field(default_factory=dict)
    endpoints: dict[str, str] = Field(default_factory=dict)
    background_fuzz: list[str] | None = None
    rounds: int = Field(default=3, ge=1, le=100)
    time_budget_seconds: int | None = Field(default=None, ge=1)
    inputs_per_round: int = Field(default=8, ge=1, le=32)
    build_timeout: int = Field(default=120, ge=1)
    run_timeout: int = Field(default=10, ge=1)
    agent_retries: int = Field(default=1, ge=0, le=3)
    # NLIP collaboration (see protocol.py / workflow.Coordinator)
    conversations: bool = Field(default=True, description="continue each role's agent session across turns (delta payloads)")
    peer_requests: bool = Field(default=True, description="route agents' structured requests to other agents / the runner")
    live_requests: bool = Field(default=True, description="agents with a shell may ask peers mid-turn through the router")
    max_requests_per_turn: int = Field(default=3, ge=0, le=8)
    live_request_budget: int = Field(default=40, ge=0, le=500)

