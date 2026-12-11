import json
import os
import stat
import sys
import time
from pathlib import Path

import pytest

from patch_validator.llm_backends import claude_command, parse_json_object, run_turn
from patch_validator.process import execute
from patch_validator.settings import Settings

ROOT = Path(__file__).resolve().parents[1]


def test_shipped_toml_loads_and_defaults_to_codex():
    s = Settings.load(ROOT / "validator.toml")
    assert s.role("pattern")["backend"] == "codex" and s.role("builder")["timeout"] == 1500
    args = s.backend_args("pattern")
    assert args[:2] == ["--backend", "codex"] and "--cyber" in args


def test_role_override_switches_backend_and_options(tmp_path):
    cfg = tmp_path / "v.toml"
    cfg.write_text('[agents]\nbackend="codex"\n[claude]\nmodel="claude-opus-5-5"\nconfig_dir="~/.claude-x"\n'
                   '[roles.family]\nbackend="claude"\neffort="max"\ntimeout=900\n[builder]\nbackend="claude"\n')
    s = Settings.load(cfg)
    fam = s.role("family")
    assert (fam["backend"], fam["model"], fam["effort"], fam["timeout"]) == ("claude", "claude-opus-5-5", "max", 900)
    assert s.role("generator")["backend"] == "codex" and s.role("builder")["backend"] == "claude"
    entry = s.agent_config("family", tmp_path / "logs")
    assert entry["timeout"] == 930 and entry["command"][1].endswith("llm_agent.py")
    assert entry["command"][entry["command"].index("--home") + 1] == os.path.expanduser("~/.claude-x")


def test_invalid_backend_and_unknown_role_key_are_rejected(tmp_path):
    bad = tmp_path / "b.toml"
    bad.write_text('[agents]\nbackend="gemini"\n')
    with pytest.raises(ValueError):
        Settings.load(bad)
    bad.write_text('[roles.family]\nmodle="x"\n')
    with pytest.raises(ValueError):
        Settings.load(bad)


def test_claude_command_read_only_vs_writable():
    ro = claude_command("m", "high", writable=False)
    assert "dontAsk" in ro and "--dangerously-skip-permissions" not in ro and "Grep" in ro
    # prefix rules have no flag analysis: nothing that can write files or run programs is allowed
    assert not any(r.startswith(("Bash(rg", "Bash(sed", "Bash(find", "Bash(xxd", "Bash(git grep")) for r in ro)
    assert "Bash(git *--output*)" in ro and "Bash(*--pre *)" in ro
    rw = claude_command("m", "high", writable=True)
    assert "--dangerously-skip-permissions" in rw and "dontAsk" not in rw
    assert "WebSearch" in ro and "WebSearch" in rw


def _fake_claude(tmp_path: Path, result: dict) -> Path:
    fake = tmp_path / "fake-claude"
    fake.write_text(f"#!{sys.executable}\nimport json, os, sys\nprompt = sys.stdin.read()\n"
                    "print(json.dumps({'type': 'system', 'cwd': os.getcwd()}))\n"
                    f"r = {result!r}\nr['result'] = r['result'].replace('PROMPT_LEN', str(len(prompt)))\n"
                    "print(json.dumps(r))\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    return fake


def test_run_turn_claude_reads_result_event(tmp_path):
    fake = _fake_claude(tmp_path, {"type": "result", "subtype": "success", "is_error": False,
                                   "result": 'Here it is: {"n": PROMPT_LEN}'})
    raw = run_turn("claude", "hello", tmp_path, tmp_path / "log", writable=False, timeout=30,
                   model="m", claude_bin=str(fake))
    assert parse_json_object(raw) == {"n": 5}
    assert (tmp_path / "log" / "claude-stream.jsonl").is_file()


def test_run_turn_claude_error_raises(tmp_path):
    fake = _fake_claude(tmp_path, {"type": "result", "subtype": "error_max_turns", "is_error": True, "result": "x"})
    with pytest.raises(RuntimeError):
        run_turn("claude", "hi", tmp_path, tmp_path / "log", writable=True, timeout=30, model="m", claude_bin=str(fake))


def test_timed_out_claude_turn_exposes_persisted_session(tmp_path):
    fake = tmp_path / "fake-claude"
    fake.write_text(f"#!{sys.executable}\nimport sys, time\nsys.stdin.read()\ntime.sleep(5)\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    from patch_validator.llm_backends import run_session_turn
    with pytest.raises(TimeoutError, match=r"SESSION_RESUMABLE:claude:[0-9a-f-]{36}"):
        run_session_turn("claude", "hi", tmp_path, tmp_path / "log", writable=False,
                         timeout=1, model="m", claude_bin=str(fake), persist=True)


def test_coordinator_timeout_stops_separate_claude_process_group(tmp_path):
    pid_file = tmp_path / "claude.pid"
    fake = tmp_path / "fake-claude"
    fake.write_text(f"#!{sys.executable}\nimport os, time\n"
                    f"open({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
                    "time.sleep(30)\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    wrapper = ("from pathlib import Path; from patch_validator.llm_backends import run_turn; "
               f"run_turn('claude', 'hi', Path({str(tmp_path)!r}), Path({str(tmp_path / 'log')!r}), "
               f"writable=False, timeout=30, model='m', claude_bin={str(fake)!r})")
    result = execute([sys.executable, "-c", wrapper], cwd=ROOT, timeout=2)
    assert result["timed_out"] and pid_file.exists()
    assert not Path(f"/proc/{pid_file.read_text()}").exists()


def test_run_deadline_stops_active_child_process(tmp_path):
    from patch_validator.process import ProcessDeadline
    pid_file = tmp_path / "child.pid"
    command = [sys.executable, "-c",
               f"import os, time; open({str(pid_file)!r}, 'w').write(str(os.getpid())); time.sleep(30)"]
    with ProcessDeadline(time.monotonic() + 1):
        result = execute(command, cwd=tmp_path, timeout=30)
    assert result["timed_out"] and pid_file.exists()
    assert not Path(f"/proc/{pid_file.read_text()}").exists()


def test_parse_json_object_variants():
    assert parse_json_object('```json\n{"a": 1}\n```') == {"a": 1}
    assert parse_json_object('{"a": 2}') == {"a": 2}
    assert parse_json_object('Result:\n{"a": {"b": 3}}\nDone.') == {"a": {"b": 3}}


def test_settings_reject_misplaced_or_mistyped_values(tmp_path):
    cases = ['[roles.familly]\nbackend="claude"\n', '[claud]\nmodel="x"\n', '[builder]\nmodle="x"\n',
             '[agents]\nmodel="x"\n', '[roles]\nfamily="claude"\n', '[claude]\nextra_args="--max-turns 80"\n',
             '[agents]\ntimeout=3600\n', '[agents]\ntimeout="600"\n', '[run]\njobs=0\n', '[codex]\ncyber="blue"\n',
             '[roles.family]\nbackend="claude"\nhome="~/.x"\n', '[codex]\neffort="max"\n']
    for text in cases:
        path = tmp_path / "c.toml"
        path.write_text(text)
        with pytest.raises(ValueError):
            Settings.load(path)


def test_role_empty_string_resets_to_default():
    s = Settings({"codex": {"home": "~/.codex-ssf"}, "roles": {"family": {"home": ""}}})
    assert "--home" not in s.backend_args("family") and "--home" in s.backend_args("pattern")


def test_parse_json_object_skips_prose_braces_and_takes_last_object():
    assert parse_json_object('I checked {x} in foo.c.\n{"a": 1}') == {"a": 1}
    assert parse_json_object('{"draft": 1}\nFinal:\n{"a": {"b": 2}}') == {"a": {"b": 2}}
    assert parse_json_object('{"a": 1}\nNote: see struct {foo}.') == {"a": 1}
    assert parse_json_object('```{"a": 1}```') == {"a": 1}


def test_project_root_resolves_container_and_claude_paths(tmp_path):
    from patch_validator.settings import PKG_ROOT

    default = Settings.load(ROOT / "validator.toml")
    assert default.project_root() == PKG_ROOT.parent
    assert default.resolve_path("claude-2.1.251") == str(PKG_ROOT.parent / "claude-2.1.251")
    assert default.resolve_path("claude", bare_as_is=True) == "claude"

    claude_cfg = Settings.load(ROOT / "examples/validator_claude.toml")
    args = claude_cfg.backend_args("pattern")
    assert args[args.index("--claude-bin") + 1] == str(PKG_ROOT.parent / "claude-2.1.251/bin/claude")

    custom = tmp_path / "v.toml"
    custom.write_text(f'project_root = "{tmp_path / "ws"}"\n'
                      '[agents]\nbackend = "claude"\n'
                      '[claude]\nbin = "claude-2.1.251/bin/claude"\n'
                      '[container]\nenabled = true\nclaude_dir = "claude-2.1.251"\n'
                      'env_file = "patch-research/.env"\nresearch_root = "patch-research"\n'
                      'git_cut_script = "patch-research/container_payload/remove-git-access.sh"\n')
    s = Settings.load(custom)
    ws = tmp_path / "ws"
    assert s.project_root() == ws
    cargs = s.backend_args("pattern")
    assert cargs[cargs.index("--claude-bin") + 1] == str(ws / "claude-2.1.251/bin/claude")
    cmd = s.container_config(image="img", project="p", fuzzers=tmp_path, patch=tmp_path / "d",
                             log_root=tmp_path, budget=60)["command"]
    assert cmd[cmd.index("--claude-dir") + 1] == str(ws / "claude-2.1.251")
    assert cmd[cmd.index("--env-file") + 1] == str(ws / "patch-research/.env")
    assert cmd[cmd.index("--research-root") + 1] == str(ws / "patch-research")
    assert cmd[cmd.index("--git-cut-script") + 1] == str(ws / "patch-research/container_payload/remove-git-access.sh")
