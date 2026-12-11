from pathlib import Path

import json
import sys

from patch_validator.models import AgentConfig, CaseConfig
from patch_validator.workflow import run


def test_usage_limit_stops_after_one_agent_failure(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(root)
    config_path = root / "examples/case.json"
    config = CaseConfig.model_validate_json(config_path.read_text())
    config.agents["invariant"] = AgentConfig(command=[sys.executable, "-c",
        "import sys; sys.stderr.write('You have hit your session limit\\n'); sys.exit(1)"])
    report = run(config, config_path.parent, tmp_path / "usage-limit")
    assert report["verdict"] == "inconclusive"
    assert report["stop_reason"] == "usage_limit"
    assert len(report["rounds"]) == 1


def test_feedback_finds_residual_asan_failure(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(root)
    config_path = root / "examples/case.json"
    config = CaseConfig.model_validate_json(config_path.read_text())
    report = run(config, config_path.parent, tmp_path / "run")
    assert report["verdict"] == "sanitizer_failure_confirmed", report.get("reason")
    assert len(report["rounds"]) == 2
    assert report["rounds"][0]["executions"][0]["sanitizer"] is None
    assert report["rounds"][1]["executions"][0]["confirmed"]
    assert "sanitizer_feedback" in (tmp_path / "run/nlip.jsonl").read_text()


def test_invariant_phase_precedes_static_analysis(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(root)
    config_path = root / "examples/case.json"
    config = CaseConfig.model_validate_json(config_path.read_text())
    config.agents["invariant"] = AgentConfig(command=["python", "examples/demo_agent.py"])
    report = run(config, config_path.parent, tmp_path / "staged")
    assert report["verdict"] == "sanitizer_failure_confirmed"
    assert report["rounds"][0]["invariant"]["invariants"][0]["id"] == "copy-bounds"
    events = [json.loads(line) for line in (tmp_path / "staged/nlip.jsonl").read_text().splitlines()]
    requests = [(i, event) for i, event in enumerate(events) if event["direction"] == "request"]
    invariant_request = next(i for i, event in requests if '"recipient": "invariant"' in json.dumps(event))
    dependency_request = next(i for i, event in requests if '"recipient": "dependency"' in json.dumps(event))
    pattern_request = next(i for i, event in requests if '"recipient": "pattern"' in json.dumps(event))
    assert invariant_request < dependency_request
    assert invariant_request < pattern_request
    assert sum('"recipient": "invariant"' in json.dumps(event) for _, event in requests) == 1
    assert '"copy-bounds"' in json.dumps(events[dependency_request])
    assert '"copy-bounds"' in json.dumps(events[pattern_request])
    assert '"failure_db"' in json.dumps(events[pattern_request])

