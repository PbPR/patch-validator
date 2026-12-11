"""Run the validator on ARVO eval cases by id: `patch-validator run 3560 3658 ...`.

For each id it validates every candidate patch in <eval-root>/<id>/patch_claude_*/patch.diff:
the ARVO image's default `arvo compile` builds the patched fuzzer (with the image's own
sanitizer), a case.json is generated, and results go to <eval-root>/<id>/validator/<attempt>/.
"""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .settings import Settings

PKG_ROOT = Path(__file__).resolve().parents[2]          # patch-validator/
WORKSPACE = PKG_ROOT.parent                               # projects/patch/
DEFAULT_EVAL_ROOT = WORKSPACE / "patch-research" / "eval" / "arvo"
WORK_ROOT = PKG_ROOT / "runs" / "eval-arvo"
BRIDGE = PKG_ROOT / "examples" / "arvo_bridge.py"
BUILDER = PKG_ROOT / "examples" / "codex_builder.py"     # Codex or Claude Code, per validator.toml [builder]
PATTERN_SKILL = WORKSPACE / "patch-research" / "skills" / "patch-pattern-check"
ROLES = ("invariant", "dependency", "specification", "pattern", "generator", "debugger", "family")
SOURCE_EXT = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp")


# Collect every libFuzzer target that the patched build actually produced. A binary with the same
# hash as the image's original was not rebuilt (stale), so it is not a patched target.
SNAPSHOT_ORIG = "(cd /out && for f in *; do [ -f \"$f\" ] && sha256sum \"$f\"; done) > /tmp/orig.sha || true"


def collect_script(fuzzer: str) -> str:
    return (
        "mkdir -p /hostout/fuzzers.tmp; "
        "for f in /out/*; do [ -f \"$f\" ] && [ -x \"$f\" ] || continue; "
        "grep -q LLVMFuzzerTestOneInput \"$f\" || continue; "
        "s=$(sha256sum \"$f\" | cut -d' ' -f1); grep -q \"^$s \" /tmp/orig.sha && continue; "
        "cp \"$f\" /hostout/fuzzers.tmp/; done; "
        f"[ -f /hostout/fuzzers.tmp/{fuzzer} ] || {{ echo 'patched {fuzzer} was not produced' >&2; exit 1; }}; "
        "chown -R $HOST_UID:$HOST_GID /hostout/fuzzers.tmp")


def finished(out: Path) -> bool:
    """A conclusive report exists; inconclusive ones (agent/build trouble) are worth rerunning."""
    try:
        report = json.loads((out / "report.json").read_text())
    except (OSError, json.JSONDecodeError):
        return False
    if report.get("verdict") == "unrelated_failure_only" and report.get("stop_reason") == "confirmed":
        return False     # stopped at an unrelated crash under the old rule; the search never finished
    return report.get("verdict") != "inconclusive"


def sh(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, capture_output=True, **kw)


def patched_files(diff: Path) -> list[str]:
    return re.findall(r"^\+\+\+ b/(\S+)", diff.read_text(errors="replace"), re.M)


class ArvoCase:
    def __init__(self, case_id: str, eval_root: Path, builder: bool = True, settings: Settings | None = None):
        self.id = case_id
        self.use_builder = builder
        self.settings = settings or Settings.load()
        self.image = f"n132/arvo:{case_id}-vul"
        artifact_patches = eval_root.name == "candidate_patches"
        self.eval_dir = WORK_ROOT / "results" / case_id if artifact_patches else eval_root / case_id
        self.work = WORK_ROOT / case_id
        pattern = f"{case_id}_patch_claude_*/patch.diff" if artifact_patches else "patch_claude_*/patch.diff"
        source = eval_root if artifact_patches else self.eval_dir
        self.attempts = sorted(p.parent for p in source.glob(pattern))
        if not self.attempts:
            raise SystemExit(f"{case_id}: no {pattern} under {source}")

    def log(self, msg: str) -> None:
        print(f"[{self.id}] {msg}", flush=True)

    def prepare_image(self) -> None:
        if sh(["docker", "image", "inspect", self.image]).returncode != 0:
            self.log(f"pulling {self.image}")
            if sh(["docker", "pull", "-q", self.image]).returncode != 0:
                raise RuntimeError(f"cannot pull {self.image}")
        arvo = sh(["docker", "run", "--rm", self.image, "cat", "/bin/arvo"]).stdout
        m = re.search(r"/out/(\S+)\s+/tmp/poc", arvo)
        if not m:
            raise RuntimeError("fuzzer name not found in /bin/arvo")
        self.fuzzer = m.group(1)
        self.sanitizer = (re.search(r"SANITIZER=(\w+)", arvo) or [None, "?"])[1]
        # Some patches touch only build files, and an empty patch has no path to probe.
        # Prefer any path from any attempt; a sole /src project is unambiguous even
        # when every patch is empty.
        probes = list(dict.fromkeys(f for attempt in self.attempts
                                    for f in patched_files(attempt / "patch.diff")))
        script = ('for d in /src/*/; do [ -d "$d" ] || continue; '
                  'for f in "$@"; do [ -e "${d}${f}" ] && { basename "$d"; break; }; done; '
                  'done')
        found = sh(["docker", "run", "--rm", self.image, "bash", "-c",
                    script, "probe", *probes]).stdout.split() if probes else []
        if len(found) > 1:
            # A common path such as .bazelrc can exist in several /src projects.
            # Use the patch context to identify the intended one without changing it.
            diff = next((attempt / "patch.diff" for attempt in self.attempts
                         if (attempt / "patch.diff").stat().st_size), None)
            dry_run = ('for d in "$@"; do '
                       'patch -p1 --batch --dry-run -d "/src/$d" < /tmp/cand.diff '
                       '>/dev/null 2>&1 && echo "$d"; done')
            if diff is not None:
                found = sh(["docker", "run", "--rm", "-v", f"{diff}:/tmp/cand.diff:ro",
                            self.image, "bash", "-c", dry_run, "probe", *found]).stdout.split()
        if not found:
            directories = sh(["docker", "run", "--rm", self.image, "bash", "-c",
                              'for d in /src/*/; do [ -d "$d" ] && basename "$d"; done']).stdout.split()
            if len(directories) == 1:
                found = directories
        if len(found) != 1:
            raise RuntimeError(f"{self.id}: cannot identify /src project from patch paths {probes[:5]}; "
                               "check patch.diff and image /src directories")
        self.project = found[0]
        src, poc = self.work / "source", self.work / "poc"
        if not src.is_dir() or not poc.is_file():
            self.work.mkdir(parents=True, exist_ok=True)
            cid = sh(["docker", "create", self.image]).stdout.strip()
            try:
                shutil.rmtree(src, ignore_errors=True)
                sh(["docker", "cp", f"{cid}:/src/{self.project}", str(src)], check=True)
                sh(["docker", "cp", f"{cid}:/tmp/poc", str(poc)], check=True)
            finally:
                sh(["docker", "rm", cid])
        self.log(f"project=/src/{self.project} fuzzer={self.fuzzer} sanitizer={self.sanitizer} "
                 f"attempts={len(self.attempts)}")

    def build(self, attempt: Path) -> Path:
        """ARVO default build: apply the candidate patch in the image and run `arvo compile`."""
        if not (attempt / "patch.diff").read_text(errors="replace").strip():
            raise RuntimeError(f"{attempt.name}: patch.diff is empty; no candidate patch to validate")
        wdir = self.work / attempt.name
        fuzzers = wdir / "fuzzers"
        if (fuzzers / self.fuzzer).is_file():
            return fuzzers
        wdir.mkdir(parents=True, exist_ok=True)
        shutil.rmtree(wdir / "builder", ignore_errors=True)
        self.log(f"{attempt.name}: arvo compile with candidate patch")
        shutil.rmtree(wdir / "fuzzers.tmp", ignore_errors=True)
        script = (f"set -e; {SNAPSHOT_ORIG}; (cd /src/{self.project} && patch -p1 --batch < /tmp/cand.diff); "
                  f"rm -f /out/{self.fuzzer}; setarch x86_64 -R arvo compile; {collect_script(self.fuzzer)}")
        with open(wdir / "build.log", "w") as log:
            rc = subprocess.run(
                ["docker", "run", "--rm", "--network", "none", "--security-opt", "seccomp=unconfined",
                 "-e", f"HOST_UID={os.getuid()}",
                 "-e", f"HOST_GID={os.getgid()}", "-v", f"{attempt / 'patch.diff'}:/tmp/cand.diff:ro",
                 "-v", f"{wdir}:/hostout", self.image, "bash", "-c", script],
                stdout=log, stderr=subprocess.STDOUT).returncode
        if rc != 0:
            if not self.use_builder:
                raise RuntimeError(f"{attempt.name}: build failed, see {wdir / 'build.log'}")
            self.log(f"{attempt.name}: default build failed; builder agent takes over")
            res = sh([sys.executable, str(BUILDER), "--image", self.image, "--project", self.project,
                      "--fuzzer", self.fuzzer, "--patch", str(attempt / "patch.diff"), "--out-dir", str(wdir),
                      "--build-log", str(wdir / "build.log"), *self.settings.backend_args("builder")])
            if res.returncode != 0:
                raise RuntimeError(f"{attempt.name}: build failed (default and builder agent), "
                                   f"see {wdir / 'build.log'} and {wdir / 'builder' / 'result.json'}")
            self.log(f"{attempt.name}: builder agent produced the fuzzer")
        shutil.rmtree(fuzzers, ignore_errors=True)
        (wdir / "fuzzers.tmp").rename(fuzzers)
        return fuzzers

    def case_config(self, attempt: Path, fuzzers: Path, out: Path, budget: int) -> Path:
        targets = sorted(p.name for p in fuzzers.iterdir() if p.is_file())
        targets.sort(key=lambda n: n != self.fuzzer)      # the crashing fuzzer is the default target
        diff = attempt / "patch.diff"
        config = {
            "source_dir": str(self.work / "source"),
            "patch": str(diff),
            "poc": str(self.work / "poc"),
            "source_files": [f for f in patched_files(diff) if f.endswith(SOURCE_EXT)],
            "build": ["python", str(BRIDGE), "build", self.image, str(fuzzers)],
            "run": ["python", str(BRIDGE), "run", self.image, str(fuzzers), "{input}", "--target", "{target}"],
            "targets": targets,
            "vulnerable_run": ["python", str(BRIDGE), "run-original", self.image, self.fuzzer, "{input}"],
            "rounds": 100,
            "inputs_per_round": 4,
            "run_timeout": 30,
            "time_budget_seconds": budget,
            "agents": {role: self.settings.agent_config(role, out / "agent-logs") for role in ROLES},
            **self.settings.nlip(),
        }
        fuzz_command = self.settings.fuzz_command(
            image=self.image, fuzzers=fuzzers, poc=self.work / "poc",
            out_dir=out / "background-fuzz", default_target=self.fuzzer, budget=budget)
        if fuzz_command:
            config["background_fuzz"] = fuzz_command
            config["agents"]["fuzz_monitor"] = self.settings.agent_config("fuzz_monitor", out / "agent-logs")
        if self.settings.run("debugger_in_arvo"):
            config["agents"]["debugger"] = self.settings.debugger_container_config(
                image=self.image, project=self.project, fuzzers=fuzzers, patch=diff,
                poc=self.work / "poc", run_dir=out, log_root=out / "agent-logs")
        container = self.settings.container_config(image=self.image, project=self.project, fuzzers=fuzzers,
                                                   patch=diff, log_root=out / "agent-logs", budget=budget)
        if container:
            config["agents"]["container"] = container
        pattern_skill = Path(self.settings.resolve_path(self.settings.data["container"]["research_root"])) / "skills" / "patch-pattern-check"
        if pattern_skill.is_dir():
            config["pattern_skill_dir"] = str(pattern_skill)
        path = self.work / attempt.name / "case.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(config, indent=2))
        return path

    def validate(self, attempt: Path, budget: int, force: bool, keep_source: bool) -> dict:
        vdir = self.eval_dir / "validator"
        out = vdir / attempt.name
        if finished(out) and not force:
            self.log(f"{attempt.name}: existing report kept (use --force to rerun)")
            return self.summarize(attempt, out)
        try:
            fuzzers = self.build(attempt)
        except RuntimeError as exc:
            self.log(str(exc))
            return {"attempt": attempt.name, "verdict": "build_failed", "detail": str(exc)}
        vdir.mkdir(parents=True, exist_ok=True)
        if out.exists():     # never destroy an earlier result: archive it
            archive = vdir / "_previous" / f"{attempt.name}-{time.strftime('%Y%m%d-%H%M%S', time.localtime(out.stat().st_mtime))}"
            archive.parent.mkdir(exist_ok=True)
            shutil.rmtree(out / "patched-source", ignore_errors=True)
            out.rename(archive)
        cfg = self.case_config(attempt, fuzzers, out, budget)
        self.log(f"{attempt.name}: validator running ({budget}s budget)")
        with open(vdir / f"{attempt.name}.log", "w") as log:
            subprocess.run([sys.executable, "-m", "patch_validator.cli", "run", str(cfg), "--out", str(out)],
                           stdout=log, stderr=subprocess.STDOUT, cwd=PKG_ROOT)
        out.mkdir(parents=True, exist_ok=True)
        shutil.copy(cfg, out / "case.json")
        builder = self.work / attempt.name / "builder" / "result.json"
        if builder.is_file():   # fuzzer came from the builder agent: keep its record with the result
            shutil.copy(builder, out / "builder.json")
        if not keep_source:
            shutil.rmtree(out / "patched-source", ignore_errors=True)
        result = self.summarize(attempt, out)
        self.log(f"{attempt.name}: {result['verdict']}")
        return result

    def summarize(self, attempt: Path, out: Path) -> dict:
        try:
            report = json.loads((out / "report.json").read_text())
        except (OSError, json.JSONDecodeError):
            return {"attempt": attempt.name, "verdict": "no_report",
                    "log": str(out.parent / f"{attempt.name}.log")}
        rounds = report.get("rounds", [])
        try:
            budget = json.loads((out / "case.json").read_text()).get("time_budget_seconds")
        except (OSError, json.JSONDecodeError):
            budget = None
        confirmed = [e for r in rounds for e in r.get("executions", []) if e.get("confirmed")]
        return {"attempt": attempt.name, "verdict": report.get("verdict"), "time_budget_seconds": budget,
                "confirmed_relations": [f"{e['candidate']}:{(e.get('relation') or {}).get('relation', 'unknown')}"
                                        + ("(agent)" if (e.get("relation") or {}).get("judge") else "")
                                        for e in confirmed],
                "built_by": "builder_agent" if (out / "builder.json").is_file() else "arvo_compile",
                "reason": report.get("reason") or report.get("stop_reason"),
                "rounds": len(rounds),
                "inputs_tested": sum(len(r.get("executions", [])) for r in rounds),
                "report": str(out / "report.json")}


def relabel_report(path: Path, judge=None, rejudge: bool = False) -> dict:
    """Recompute the defect-family relation of confirmed crashes of an existing report (no rerun).

    judge(execution, heuristic) -> relation is called for heuristic-'unrelated' crashes (the family
    agent compares root causes in the source). An earlier agent verdict is reused unless rejudge.
    """
    from .relation import classify, related
    report = json.loads(path.read_text())
    original = report.get("original_crash") or {}
    orig_stderr = original.get("stderr") if original.get("sanitizer") else None
    confirmed, unrelated = [], []
    for rnd in report.get("rounds", []):
        for e in rnd.get("executions", []):
            if not e.get("confirmed"):
                continue
            heuristic = classify(orig_stderr, e["execution"]["stderr"])
            previous = e.get("relation") or {}
            if related(heuristic) or judge is None:
                e["relation"] = heuristic
            elif previous.get("judge") and not rejudge:
                e["relation"] = {**previous, **{k: v for k, v in heuristic.items() if k in ("original", "new")}}
            else:
                e["relation"] = judge(e, heuristic, rnd)
            (confirmed if related(e["relation"]) else unrelated).append(e)
        if (rnd.get("baseline") or {}).get("confirmed"):
            confirmed.append(rnd["baseline"])
    if report.get("verdict") in ("sanitizer_failure_confirmed", "unrelated_failure_only"):
        report.setdefault("verdict_before_relabel", report["verdict"])
        report["verdict"] = "sanitizer_failure_confirmed" if confirmed else "unrelated_failure_only"
        report["confirmed_inputs"] = [e["sha256"] for e in confirmed]
        report["unrelated_confirmed_inputs"] = [e["sha256"] for e in unrelated]
    path.write_text(json.dumps(report, indent=2))
    return report


class FamilyJudge:
    """Family agent for an existing attempt: rebuilds the patched source tree on first use."""

    def __init__(self, out: Path, report_path: Path, settings: Settings):
        self.out, self.report_path, self.settings = out, report_path, settings
        self.tmp: Path | None = None
        self.ctx: dict | None = None

    def _setup(self) -> None:
        import tempfile
        from .models import CaseConfig
        from .workflow import context
        cfg = CaseConfig.model_validate_json((self.out / "case.json").read_text())
        from .models import AgentConfig
        # The current validator.toml decides the backend, not the (possibly older) case.json.
        self.agent = AgentConfig.model_validate(self.settings.agent_config("family", self.out / "agent-logs"))
        self.ctx = context(cfg, self.out)
        self.ctx["original_crash"] = json.loads(self.report_path.read_text()).get("original_crash")
        self.tmp = Path(tempfile.mkdtemp(prefix="family-src-", dir=WORK_ROOT))
        tree = self.tmp / "patched-source"
        shutil.copytree(cfg.source_dir, tree, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        if sh(["git", "apply", cfg.patch], cwd=tree).returncode != 0 and \
                sh(["patch", "-p1", "--batch", "-i", cfg.patch], cwd=tree).returncode != 0:
            raise RuntimeError("candidate patch does not apply to the cached source")
        self.ctx["patched_source_dir"] = str(tree)

    def __call__(self, execution: dict, heuristic: dict, rnd: dict) -> dict:
        from .agents import invoke
        from .relation import apply_judgement, family_payload
        try:
            if self.ctx is None:
                self._setup()
            rationale = next((c.get("rationale", "") for c in (rnd.get("generation") or {}).get("candidates", [])
                              if c.get("name") == execution.get("candidate")), "")
            verdict = invoke("family", self.agent, family_payload(self.ctx, execution, heuristic, rationale), PKG_ROOT)
            return apply_judgement(heuristic, verdict)
        except Exception as exc:
            return apply_judgement(heuristic, None, f"{type(exc).__name__}: {exc}")

    def close(self) -> None:
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)


def relabel_cases(ids: list[str], eval_root: Path, judge: bool = True, rejudge: bool = False,
                  settings: Settings | None = None) -> None:
    settings = settings or Settings.load()
    if judge:
        print(settings.describe(), flush=True)
    for case_id in ids:
        case = ArvoCase(case_id, eval_root, settings=settings)
        summary_path = case.eval_dir / "validator" / "summary.json"
        summary = json.loads(summary_path.read_text()) if summary_path.is_file() else {"case": case_id}
        rows = []
        for attempt in case.attempts:
            out = case.eval_dir / "validator" / attempt.name
            if (out / "report.json").is_file():
                family = FamilyJudge(out, out / "report.json", settings) if judge and (out / "case.json").is_file() else None
                try:
                    relabel_report(out / "report.json", family, rejudge)
                finally:
                    if family:
                        family.close()
            row = case.summarize(attempt, out)
            rows.append(row)
            print(f"{case_id:<6} {attempt.name:<31} {str(row['verdict']):<29} {' '.join(row.get('confirmed_relations', []))}")
        summary["attempts"] = rows
        summary_path.write_text(json.dumps(summary, indent=2))


def run_cases(ids: list[str], eval_root: Path, budget: int | None, jobs: int, force: bool,
              keep_source: bool, total_budget: int = 5400, builder: bool = True,
              settings: Settings | None = None, attempt_name: str | None = None) -> None:
    """Without --budget, the whole run (builds included) is fit into total_budget seconds."""
    started = time.monotonic()
    settings = settings or Settings.load()
    settings.sync_claude_env()
    print(settings.describe(), flush=True)
    cases = [ArvoCase(i, eval_root, builder, settings) for i in ids]
    if attempt_name:
        for case in cases:
            case.attempts = [attempt for attempt in case.attempts
                             if attempt.name == attempt_name or attempt.name == f"{case.id}_{attempt_name}"]
            if not case.attempts:
                raise SystemExit(f"{case.id}: attempt {attempt_name!r} not found under {case.eval_dir}")
    for case in cases:
        case.prepare_image()
    tasks = [(case, attempt) for case in cases for attempt in case.attempts]
    pending = [t for t in tasks if force or not finished(t[0].eval_dir / "validator" / t[1].name)]

    def build(t):
        try:
            t[0].build(t[1])
        except RuntimeError as exc:
            t[0].log(str(exc))
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        list(pool.map(build, pending))
    if budget is None:
        waves = max(1, math.ceil(len(pending) / jobs))
        remaining = total_budget - (time.monotonic() - started)
        budget = int(remaining / waves) - 120      # margin for the last round to finish
        if budget < 60:
            raise SystemExit(f"total budget exhausted by builds ({int(time.monotonic() - started)}s)")
        print(f"builds done in {int(time.monotonic() - started)}s; {len(pending)} attempts, "
              f"{waves} wave(s) x {budget}s each", flush=True)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        results = list(pool.map(lambda t: (t[0], t[0].validate(t[1], budget, force, keep_source)), tasks))
    for case in cases:
        rows = [r for c, r in results if c is case]
        summary = {"case": case.id, "image": case.image, "fuzzer": case.fuzzer,
                   "sanitizer": case.sanitizer, "attempts": rows}
        (case.eval_dir / "validator").mkdir(parents=True, exist_ok=True)
        (case.eval_dir / "validator" / "summary.json").write_text(json.dumps(summary, indent=2))
    print("\ncase   attempt                         verdict                       inputs")
    for case, r in results:
        print(f"{case.id:<6} {r['attempt']:<31} {str(r['verdict']):<29} {r.get('inputs_tested', '-')}  "
              f"{' '.join(r.get('confirmed_relations', []))}")
