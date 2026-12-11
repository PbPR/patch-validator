import base64
import importlib.util
import io
import json
import sys
from pathlib import Path

import pytest

from patch_validator.input_edits import apply_edits, materialize_candidate


def test_edits_keep_untouched_seed_bytes():
    seed = b"HEADER:old"
    assert apply_edits(seed, [{"offset": 7, "delete": 3,
                               "insert_hex": b"new content".hex()}]) == b"HEADER:new content"


def test_full_format_change_and_overlap_rejection():
    seed = b"old"
    assert apply_edits(seed, [{"offset": 0, "delete": 3,
                               "insert_hex": b"new".hex()}]) == b"new"
    with pytest.raises(ValueError, match="overlap"):
        apply_edits(seed, [{"offset": 0, "delete": 2, "insert_hex": ""},
                           {"offset": 1, "delete": 1, "insert_hex": ""}])


def test_candidate_can_use_seed_or_new_structure():
    seed = b"old"
    assert materialize_candidate(seed, "edit", [{"offset": 1, "delete": 1,
                                                 "insert_hex": b"a".hex()}], "") == b"oad"
    assert materialize_candidate(seed, "new", [], b"new format".hex()) == b"new format"
    with pytest.raises(ValueError, match="also supplied"):
        materialize_candidate(seed, "new", [{"offset": 0, "delete": 0,
                                              "insert_hex": ""}], b"new".hex())


def _llm_agent_module():
    path = Path(__file__).resolve().parents[1] / "examples/llm_agent.py"
    spec = importlib.util.spec_from_file_location("validator_llm_agent_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_generation_keeps_valid_candidate_after_bad_hex():
    agent = _llm_agent_module()
    raw = {"summary": "Two inputs", "requests": [], "candidates": [
        {"name": "bad", "mode": "new", "edits": [], "data_hex": "abc",
         "hypothesis_ids": ["h1"], "rationale": "test"},
        {"name": "good", "mode": "new", "edits": [], "data_hex": "4142",
         "hypothesis_ids": ["h1"], "rationale": "test"},
    ]}
    result, errors = agent.prepare_generation(raw, b"seed")
    assert [item["name"] for item in result["candidates"]] == ["good"]
    assert base64.b64decode(result["candidates"][0]["data_base64"]) == b"AB"
    assert errors[0]["name"] == "bad"


def test_generator_repairs_malformed_answer_once(tmp_path, monkeypatch, capsys):
    agent = _llm_agent_module()
    calls = []

    def fake_turn(*args, **kwargs):
        calls.append((args, kwargs))
        if len(calls) == 1:
            return json.dumps({"answer": "no"}), "session-1"
        return json.dumps({"summary": "Repaired", "requests": [], "candidates": [
            {"name": "fixed", "mode": "new", "edits": [], "data_hex": "41",
             "hypothesis_ids": ["h1"], "rationale": "test"}
        ]}), "session-1"

    monkeypatch.setattr(agent, "run_session_turn", fake_turn)
    monkeypatch.setattr(sys, "argv", ["llm_agent.py", "--log-root", str(tmp_path)])
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({
        "role": "generator", "kind": "task", "session": {"persist": True},
        "task": {"round": 1, "case": {"poc_base64": "QQ=="},
                 "hypotheses": [{"id": "h1"}], "max_candidates": 2},
        "output_schema": {},
    })))
    agent.main()
    result = json.loads(capsys.readouterr().out)
    assert [item["name"] for item in result["candidates"]] == ["fixed"]
    assert result["_session"]["id"] == "session-1"
    assert len(calls) == 2
    assert calls[1][1]["session"] == "session-1"
