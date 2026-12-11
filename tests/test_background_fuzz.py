import importlib.util
import json
import subprocess
import sys
from pathlib import Path

from patch_validator.models import AgentConfig, CaseConfig
from patch_validator.settings import Settings
from patch_validator.workflow import run


def _fuzz_module():
    path = Path(__file__).resolve().parents[1] / "examples/arvo_fuzz.py"
    spec = importlib.util.spec_from_file_location("arvo_fuzz_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_background_fuzz_confirms_crash_and_stops_campaign(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(root)
    config_path = root / "examples/case.json"
    config = CaseConfig.model_validate_json(config_path.read_text())
    config.targets = ["demo"]
    config.rounds = 2
    config.time_budget_seconds = None
    fuzz_dir = tmp_path / "run/background-fuzz"
    fake = tmp_path / "fake_fuzz.py"
    fake.write_text('''import os, sys, time
from pathlib import Path
root = Path(sys.argv[1])
crashes = root / "findings/demo/default/crashes"
crashes.mkdir(parents=True, exist_ok=True)
p = crashes / "id:000000,src:seed"
p.write_bytes(b"C!654321")
os.utime(p, (time.time() - 10, time.time() - 10))
while not (root / "STOP").exists():
    time.sleep(0.1)
''')
    config.background_fuzz = [sys.executable, str(fake), str(fuzz_dir)]
    config.agents["invariant"] = AgentConfig(
        command=[sys.executable, "-c", "import time; time.sleep(10)"], timeout=30)
    config.agents["fuzz_monitor"] = AgentConfig(command=[sys.executable, "-c",
        "import json; print(json.dumps({'summary':'Observed a crash','next_test':'Check a sibling path'}))"])
    report = run(config, config_path.parent, tmp_path / "run")
    assert report["verdict"] == "sanitizer_failure_confirmed", report
    fuzz_rounds = [r for r in report["rounds"] if r.get("source") == "background_fuzz"]
    assert fuzz_rounds
    result = fuzz_rounds[0]["executions"][0]
    assert result["confirmed"] and result["source"] == "background_fuzz"
    assert result["fuzz_monitor"]["summary"] == "Observed a crash"
    assert (fuzz_dir / "STOP").exists()


def test_claude_settings_enable_model_free_fuzzing_and_haiku_monitor(tmp_path):
    settings = Settings.load(Path(__file__).resolve().parents[1] / "examples/validator_claude.toml")
    assert settings.data["fuzz"]["enabled"]
    assert settings.role("fuzz_monitor")["model"] == "claude-haiku-5-5"
    command = settings.fuzz_command(image="image", fuzzers=tmp_path / "fuzzers",
                                    poc=tmp_path / "poc", out_dir=tmp_path / "out",
                                    default_target="target", budget=300)
    assert command[1].endswith("arvo_fuzz.py")
    assert command[command.index("--seconds") + 1] == "300"


def test_driver_detection_checks_runtime_not_callback_alone(tmp_path, monkeypatch):
    fuzz = _fuzz_module()
    binary = tmp_path / "target"
    binary.write_bytes(b"x")
    state = {"kind": "afl"}

    def fake_run(cmd, **kwargs):
        if cmd[0] == "nm":
            symbols = ("__afl_area_ptr LLVMFuzzerTestOneInput" if state["kind"] == "afl"
                       else "LLVMFuzzerTestOneInput")
            return subprocess.CompletedProcess(cmd, 0, stdout=symbols, stderr="")
        help_text = "libFuzzer flags: -max_total_time" if state["kind"] == "libfuzzer" else "unknown option"
        return subprocess.CompletedProcess(cmd, 0 if state["kind"] == "libfuzzer" else 1,
                                           stdout=help_text, stderr="")

    monkeypatch.setattr(fuzz.subprocess, "run", fake_run)
    assert fuzz.detect_driver(binary, "image", tmp_path) == "afl"
    state["kind"] = "libfuzzer"
    assert fuzz.detect_driver(binary, "image", tmp_path) == "libfuzzer"
    state["kind"] = "unknown"
    assert fuzz.detect_driver(binary, "image", tmp_path) == "unknown"


def test_fuzz_startup_rejects_fast_success_without_fuzzing(tmp_path):
    fuzz = _fuzz_module()
    stdout = tmp_path / "out.log"
    stderr = tmp_path / "err.log"
    stdout.write_text("")
    stderr.write_text("")
    finished = type("Finished", (), {"poll": lambda self: 0})()
    assert not fuzz.startup_ok(finished, "libfuzzer", tmp_path, stdout, stderr, tmp_path / "STOP", 3)
    stats = tmp_path / "default/fuzzer_stats"
    stats.parent.mkdir()
    stats.write_text("execs_done : 42\n")
    assert fuzz.startup_ok(finished, "afl", tmp_path, stdout, stderr, tmp_path / "STOP", 3)
    stderr.write_text("INFO: Running with entropic power schedule\n")
    assert fuzz.startup_ok(finished, "libfuzzer", tmp_path, stdout, stderr, tmp_path / "STOP", 3)


def test_unknown_driver_retries_other_engine(tmp_path, monkeypatch):
    fuzz = _fuzz_module()
    fuzzers = tmp_path / "fuzzers"
    fuzzers.mkdir()
    (fuzzers / "target").write_bytes(b"binary")
    poc = tmp_path / "poc"
    poc.write_bytes(b"seed")
    out = tmp_path / "out"
    monkeypatch.setattr(fuzz, "detect_driver", lambda *args: "unknown")
    monkeypatch.setattr(fuzz.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0))

    class FakeProcess:
        def __init__(self, cmd, **kw):
            self.returncode = 0
            if "-max_total_time=" in cmd[-1]:
                kw["stderr"].write("INFO: Running with entropic power schedule\n")
                kw["stderr"].flush()

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            return self.returncode

    monkeypatch.setattr(fuzz.subprocess, "Popen", FakeProcess)
    monkeypatch.setattr(sys, "argv", ["arvo_fuzz.py", "--image", "image", "--fuzzers", str(fuzzers),
                                      "--poc", str(poc), "--out-dir", str(out),
                                      "--default-target", "target", "--seconds", "3"])
    fuzz.main()
    status = json.loads((out / "status.json").read_text())
    assert status["drivers"] == {"target": "libfuzzer"}
    assert [attempt["started"] for attempt in status["startup_attempts"]["target"]] == [False, True]
