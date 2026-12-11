import json
import sys
from pathlib import Path

from patch_validator.models import AgentConfig, CaseConfig
from patch_validator.settings import Settings
from patch_validator.workflow import run

FAKE = r'''
import json, os, sys, time
from pathlib import Path
task = json.load(sys.stdin)["task"]
inputs, stop = Path(task["inputs_dir"]), Path(task["stop_file"])
assert task["case"]["original_crash"] and task["case"]["patched_source_dir"]
(inputs / "unknown_target").mkdir(parents=True, exist_ok=True)
f = inputs / "c_record"
f.write_bytes(b"C!654321")
os.utime(f, (time.time() - 10, time.time() - 10))
t0 = time.time()
while not stop.exists() and time.time() - t0 < 60:
    time.sleep(0.2)
print(json.dumps({"summary": "saved one crash", "findings": ["type C bypasses the guard"],
                  "inputs": ["c_record"], "status": "stopped" if stop.exists() else "timeout"}))
'''


def test_container_inputs_are_confirmed_and_agent_is_stopped(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(root)
    fake = tmp_path / "fake_container.py"
    fake.write_text(FAKE)
    config_path = root / "examples/case.json"
    config = CaseConfig.model_validate_json(config_path.read_text())
    config.agents["container"] = AgentConfig(command=[sys.executable, str(fake)], timeout=120)
    report = run(config, config_path.parent, tmp_path / "run")
    assert report["verdict"] == "sanitizer_failure_confirmed", report.get("reason")
    container_rounds = [r for r in report["rounds"] if r.get("source") == "container"]
    assert container_rounds, report["rounds"]
    hit = container_rounds[0]["executions"][0]
    assert hit["source"] == "container" and hit["confirmed"] and hit["candidate"] == "container:c_record"
    assert report["container"]["status"] == "stopped"            # STOP file reached the agent
    assert (tmp_path / "run/container/STOP").exists()


def test_container_input_is_confirmed_while_other_agent_is_busy(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(root)
    fake = tmp_path / "fake_container.py"
    fake.write_text(FAKE)
    config_path = root / "examples/case.json"
    config = CaseConfig.model_validate_json(config_path.read_text())
    config.rounds = 1
    config.time_budget_seconds = None
    config.agents["container"] = AgentConfig(command=[sys.executable, str(fake)], timeout=120)
    pid_file = tmp_path / "invariant.pid"
    config.agents["invariant"] = AgentConfig(command=[sys.executable, "-c",
        f"import os, time; open({str(pid_file)!r}, 'w').write(str(os.getpid())); time.sleep(30)"],
                                             timeout=120)
    report = run(config, config_path.parent, tmp_path / "run")
    assert report["verdict"] == "sanitizer_failure_confirmed", report
    assert report["elapsed_seconds"] < 15, report["elapsed_seconds"]
    assert pid_file.exists() and not Path(f"/proc/{pid_file.read_text()}").exists()
    assert any(r.get("source") == "container" and any(e.get("confirmed") for e in r["executions"])
               for r in report["rounds"])


def test_confirmed_container_input_skips_later_agent_roles(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(root)
    fake = tmp_path / "fake_container.py"
    fake.write_text(FAKE)
    config_path = root / "examples/case.json"
    config = CaseConfig.model_validate_json(config_path.read_text())
    config.agents["container"] = AgentConfig(command=[sys.executable, str(fake)], timeout=120)
    config.agents["invariant"] = AgentConfig(
        command=[sys.executable, "-c", "import time; time.sleep(3); exec(open('examples/demo_agent.py').read())"],
        timeout=120)
    out = tmp_path / "run"
    report = run(config, config_path.parent, out)
    assert report["verdict"] == "sanitizer_failure_confirmed", report
    trace = [json.loads(line) for line in (out / "nlip.jsonl").read_text().splitlines()]
    assert not any(event.get("direction") == "request" and
                   '"recipient": "dependency"' in json.dumps(event) for event in trace)


def test_container_config_only_when_enabled(tmp_path):
    kw = dict(image="n132/arvo:1-vul", project="p", fuzzers=tmp_path, patch=tmp_path / "d", log_root=tmp_path, budget=3000)
    assert Settings().container_config(**kw) is None
    entry = Settings({"container": {"enabled": True, "timeout": 600, "effort": "high"}}).container_config(**kw)
    cmd = entry["command"]
    assert cmd[1].endswith("container_agent.py") and entry["timeout"] == 900
    assert cmd[cmd.index("--timeout") + 1] == "600" and cmd[cmd.index("--effort") + 1] == "high"
    assert "--git-cut-script" in cmd and "--env-file" in cmd and cmd[cmd.index("--egress") + 1] == "allowlist"
