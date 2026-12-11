import importlib.util
import io
import json
import subprocess
import sys
from pathlib import Path

from patch_validator.settings import Settings


ROOT = Path(__file__).resolve().parents[1]


def load_wrapper():
    spec = importlib.util.spec_from_file_location("arvo_debugger_test", ROOT / "examples/arvo_debugger.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_claude_config_uses_arvo_debugger_without_independent_container(tmp_path):
    settings = Settings.load(ROOT / "examples/validator_claude.toml")
    assert settings.run("debugger_in_arvo") is True
    assert settings.container_config(image="image", project="project", fuzzers=tmp_path,
                                     patch=tmp_path / "patch", log_root=tmp_path, budget=60) is None
    entry = settings.debugger_container_config(image="image", project="project", fuzzers=tmp_path,
                                               patch=tmp_path / "patch", poc=tmp_path / "poc",
                                               run_dir=tmp_path, log_root=tmp_path / "logs")
    assert entry["command"][1].endswith("arvo_debugger.py")
    assert entry["timeout"] == 930


def test_peer_request_uses_peer_answer_schema():
    wrapper = load_wrapper()
    prompt = wrapper.debugger_prompt(
        {"kind": "request", "session": {"resume": "existing"},
         "coordinator_message": "Was the sink reached?", "output_schema": {"answer": "str"}},
        {"from": "dependency", "case": {}}, "harfbuzz")
    assert "direct question from dependency" in prompt
    assert "PeerAnswer" in prompt
    assert "do not return a task Analysis object" in prompt


def test_debugger_turn_runs_in_arvo_and_resumes_session(tmp_path, monkeypatch, capsys):
    wrapper = load_wrapper()
    run_dir = tmp_path / "run"
    inputs = run_dir / "inputs"
    inputs.mkdir(parents=True)
    (inputs / "seed").write_bytes(b"AB")
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[:2] == ["docker", "run"] and "stdout" in kwargs:
            kwargs["stdout"].write(json.dumps({"type": "result", "subtype": "success",
                "is_error": False, "result": json.dumps({"summary": "Tested in image", "hypotheses": [],
                                                           "requests": []}),
                "session_id": "debug-session"}) + "\n")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(wrapper.subprocess, "run", fake_run)
    argv = ["arvo_debugger.py", "--image", "arvo:test", "--project", "harfbuzz",
            "--fuzzers", str(tmp_path / "fuzzers"), "--patch", str(tmp_path / "patch.diff"),
            "--poc", str(tmp_path / "poc"), "--run-dir", str(run_dir),
            "--claude-dir", str(tmp_path / "claude"), "--env-file", str(tmp_path / "env"),
            "--log-root", str(tmp_path / "logs"), "--research-root", str(tmp_path),
            "--model", "claude-sonnet-5-5", "--egress", "open"]
    request = {"role": "debugger", "kind": "task", "session": {"persist": True},
               "coordinator_message": "Investigate this input", "output_schema": {"summary": "str"},
               "task": {"case": {"targets": ["hb-shape-fuzzer"]},
                        "inputs": [{"path": str(inputs / "seed"), "target": "hb-shape-fuzzer"}]}}
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(request)))
    wrapper.main()
    first = json.loads(capsys.readouterr().out)
    assert first["_session"]["id"] == "debug-session"
    prompt = next((tmp_path / "logs").glob("*/prompt.txt")).read_text()
    assert "/src/harfbuzz" in prompt and "/validator-out/inputs/seed" in prompt
    assert "setarch x86_64 -R /out/hb-shape-fuzzer" in prompt
    assert "--session-id" in calls[0][-1]

    request["session"] = {"resume": "debug-session", "persist": False}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(request)))
    wrapper.main()
    assert json.loads(capsys.readouterr().out)["_session"]["id"] == "debug-session"
    second_run = [cmd for cmd in calls if cmd[:2] == ["docker", "run"] and "bash" in cmd][-1]
    assert "--resume debug-session" in second_run[-1]
