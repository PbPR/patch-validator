"""Build the candidate in an isolated copy and execute only operator-defined commands."""
from __future__ import annotations

import base64
import hashlib
import os
import json
import re
import shutil
from pathlib import Path

from .models import CaseConfig, Candidate
from .process import execute

ASAN = re.compile(r"ERROR: AddressSanitizer:")
MSAN = re.compile(r"WARNING: MemorySanitizer:")
UBSAN = re.compile(r"(?:^|\n)[^\n]*:\d+(?::\d+)?: runtime error:", re.I)


def sanitizer_signal(stderr: str, source_root: Path | None = None) -> str | None:
    if ASAN.search(stderr):
        return "ASan"
    if MSAN.search(stderr):
        return "MSan"
    match = UBSAN.search(stderr)
    if not match:
        return None
    if source_root is not None:
        diagnostic = match.group().strip().split(":", 1)[0]
        if not any(source_root.rglob(Path(diagnostic).name)):
            return None
    return "UBSan"


class Runner:
    def __init__(self, config: CaseConfig, config_dir: Path, out: Path):
        self.config = config
        self.base = config_dir
        self.out = out
        self.repo = out / "patched-source"
        self.inputs = out / "inputs"
        self.results = out / "executions"
        self.built = False

    def path(self, value: str) -> Path:
        p = Path(value)
        return (p if p.is_absolute() else self.base / p).resolve()

    def prepare(self) -> dict:
        if self.built:
            return {"status": "built"}
        source = self.path(self.config.source_dir)
        patch = self.path(self.config.patch)
        if not source.is_dir() or not patch.is_file():
            raise ValueError("source_dir or patch does not exist")
        if source == self.out or source in self.out.parents or self.out in source.parents:
            raise ValueError("output directory must be separate from source_dir")
        shutil.copytree(source, self.repo, symlinks=True,
                        ignore=shutil.ignore_patterns(".git", "build", "__pycache__"))
        initialized = execute(["git", "init", "-q"], cwd=self.repo, timeout=30)
        if initialized["returncode"] != 0:
            return {"status": "setup_failed", "detail": initialized["stderr"]}
        applied = execute(["git", "apply", "--check", str(patch)], cwd=self.repo, timeout=30)
        if applied["returncode"] != 0:
            return {"status": "patch_failed", "detail": applied["stderr"]}
        applied = execute(["git", "apply", str(patch)], cwd=self.repo, timeout=30)
        if applied["returncode"] != 0:
            return {"status": "patch_failed", "detail": applied["stderr"]}
        env = os.environ.copy()
        env.setdefault("CFLAGS", "-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer")
        env.setdefault("CXXFLAGS", env["CFLAGS"])
        env.setdefault("LDFLAGS", "-fsanitize=address,undefined")
        build = execute(self.config.build, cwd=self.repo, timeout=self.config.build_timeout, env=env)
        (self.out / "build.json").write_text(__import__("json").dumps(build, indent=2))
        if build["returncode"] != 0 or build["timed_out"]:
            return {"status": "build_failed", "detail": build["stderr"][-4000:]}
        self.inputs.mkdir(exist_ok=True)
        self.results.mkdir(exist_ok=True)
        self.built = True
        return {"status": "built"}

    def run(self, payload: dict) -> dict:
        if not self.built:
            raise ValueError("runner has not built the patched program")
        candidate = Candidate.model_validate(payload["candidate"])
        data = base64.b64decode(candidate.data_base64)
        digest = hashlib.sha256(data).hexdigest()
        input_path = self.inputs / digest
        input_path.write_bytes(data)
        target = candidate.target or (self.config.targets[0] if self.config.targets else "")
        if self.config.targets and target not in self.config.targets:
            return {"candidate": candidate.name, "sha256": digest, "target": target,
                    "hypothesis_ids": candidate.hypothesis_ids, "sanitizer": None, "reproduced": False,
                    "execution": {"command": [], "returncode": None, "timed_out": False, "output_truncated": False,
                                  "stdout": "", "stderr": f"unknown target {target!r}; valid: {self.config.targets}"},
                    "reachability": None}
        argv = [v.replace("{input}", str(input_path)).replace("{workspace}", str(self.repo)).replace("{target}", target)
                for v in self.config.run]
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        result = execute(argv, cwd=self.repo, timeout=self.config.run_timeout, env=env)
        reachability = None
        if self.config.probe_binary:
            checkpoints = payload.get("checkpoints", [])[:12]
            valid, invalid = [], []
            for checkpoint in checkpoints:
                location = checkpoint["location"]
                match = re.fullmatch(r"(.+):(\d+)", location)
                if match:
                    source = (self.repo / match.group(1)).resolve()
                    line_no = int(match.group(2))
                    if not source.is_relative_to(self.repo) or not source.is_file():
                        invalid.append({**checkpoint, "reason": "source file unavailable"})
                        continue
                    lines = source.read_text(errors="replace").splitlines()
                    if not (1 <= line_no <= len(lines)) or checkpoint["expected_text"] not in lines[line_no - 1]:
                        invalid.append({**checkpoint, "reason": "expected text does not match source line"})
                        continue
                valid.append(checkpoint)
            if valid:
                script = Path(__file__).resolve().parents[2] / "examples" / "gdb_reach.py"
                probe_argv = ["python", str(script), str(self.path(self.config.probe_binary)),
                              str(input_path), "--timeout", str(self.config.probe_timeout)]
                for checkpoint in valid:
                    probe_argv += ["--breakpoint", f"{checkpoint['label']}={checkpoint['location']}"]
                probe = execute(probe_argv, cwd=self.repo, timeout=self.config.probe_timeout + 5)
            else:
                probe = None
            try:
                reachability = ({**json.loads(probe["stdout"]), "checkpoint_purposes": valid,
                                 "invalid_checkpoints": invalid}
                                if probe and not probe["timed_out"] else
                                {"status": "timeout", "invalid_checkpoints": invalid} if probe else
                                {"status": "no_checkpoints", "invalid_checkpoints": invalid})
            except json.JSONDecodeError:
                reachability = {"status": "invalid_output", "stderr": probe["stderr"][-500:]}
        signal = sanitizer_signal(result["stderr"], self.repo)
        report = {"candidate": candidate.name, "sha256": digest, "target": target or None,
                  "hypothesis_ids": candidate.hypothesis_ids,
                  "sanitizer": signal, "reproduced": bool(signal and not result["timed_out"]),
                  "execution": result, "reachability": reachability}
        (self.results / f"{digest}{'-' + target if target else ''}.json").write_text(__import__("json").dumps(report, indent=2))
        return report

