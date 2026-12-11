"""validator.toml: which LLM backend (Codex or Claude Code) each agent role uses, and run defaults.

Lookup order: --config PATH, $PATCH_VALIDATOR_CONFIG, <patch-validator>/validator.toml, built-in
defaults (Codex for every role, as before). See validator.toml for the documented options.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

PKG_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PATH = PKG_ROOT / "validator.toml"
AGENT_SCRIPT = PKG_ROOT / "examples" / "llm_agent.py"
CONTAINER_SCRIPT = PKG_ROOT / "examples" / "container_agent.py"
ARVO_DEBUGGER_SCRIPT = PKG_ROOT / "examples" / "arvo_debugger.py"
ARVO_FUZZ_SCRIPT = PKG_ROOT / "examples" / "arvo_fuzz.py"
RESEARCH = PKG_ROOT.parent / "patch-research"
BACKENDS = ("codex", "claude")

DEFAULTS: dict = {
    "project_root": "",
    "claude-teams": False,
    "agents": {"backend": "codex", "timeout": 600},
    "codex": {"model": "gpt-6-sol", "effort": "medium", "cyber": "daybreak_blue", "home": ""},
    "claude": {"model": "claude-opus-5-5", "effort": "high", "bin": "claude", "config_dir": "", "extra_args": []},
    "roles": {},
    "builder": {"backend": "", "timeout": 1500},
    "run": {"total_budget": 5400, "jobs": 3, "builder": True, "debugger_in_arvo": False},
    "fuzz": {"enabled": False, "max_targets": 1, "cpus_per_target": 1},
    # NLIP collaboration between the agents (see collaboration.py)
    "nlip": {"conversations": True, "peer_requests": True, "live_requests": True,
             "max_requests_per_turn": 3, "live_request_budget": 40},
    # Claude Code inside the ARVO container with every tool, set up like the nogt reviews.
    "container": {"enabled": False, "model": "claude-opus-5", "effort": "",
                  "claude_dir": "claude-2.1.251",
                  "env_file": "patch-research/.env",
                  "git_cut_script": "patch-research/container_payload/remove-git-access.sh",
                  "egress": "allowlist", "network": "bridge", "research_root": "patch-research",
                  "cpus": 4, "timeout": 0},
}
AGENT_ROLES = ("invariant", "dependency", "specification", "pattern", "generator", "debugger", "family", "fuzz_monitor")
BACKEND_KEYS = {"codex": {"model", "effort", "cyber", "home"},
                "claude": {"model", "effort", "bin", "config_dir", "extra_args"}}
ROLE_KEYS = {"backend", "timeout"} | BACKEND_KEYS["codex"] | BACKEND_KEYS["claude"]
EFFORTS = {"codex": {"minimal", "low", "medium", "high", "xhigh"},
           "claude": {"low", "medium", "high", "xhigh", "max"}}
CYBERS = {"standard", "daybreak_blue", "daybreak_red"}
MAX_AGENT_TIMEOUT = 3570          # AgentConfig allows 3600; the validator adds 30 s


def _merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for key, value in over.items():
        out[key] = _merge(base[key], value) if isinstance(value, dict) and isinstance(base.get(key), dict) else value
    return out


class Settings:
    def __init__(self, data: dict | None = None, path: Path | None = None):
        self.path = path
        self.data = _merge(DEFAULTS, data or {})
        self._check()

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Settings":
        chosen = path or os.environ.get("PATCH_VALIDATOR_CONFIG") or (DEFAULT_PATH if DEFAULT_PATH.is_file() else None)
        if not chosen:
            return cls()
        chosen = Path(chosen).expanduser().resolve()
        with open(chosen, "rb") as handle:
            return cls(tomllib.load(handle), chosen)

    def project_root(self) -> Path:
        """Shared base directory of patch-validator and patch-research ("" = PKG_ROOT.parent)."""
        raw = self.data["project_root"]
        if not raw:
            return PKG_ROOT.parent
        path = Path(os.path.expanduser(raw))
        if not path.is_absolute() and self.path is not None:
            path = self.path.parent / path
        return path.resolve()

    def resolve_path(self, value: str, *, bare_as_is: bool = False) -> str:
        """Resolve a path relative to project_root; keep ~ / absolute paths (or bare commands) intact."""
        if not value:
            return ""
        expanded = os.path.expanduser(value)
        if bare_as_is and "/" not in expanded and "\\" not in expanded and not expanded.startswith("."):
            return value
        path = Path(expanded)
        return str(path if path.is_absolute() else (self.project_root() / path))

    def sync_claude_env(self) -> None:
        """Select the ARVO container credentials for this validator run."""
        research = Path(self.resolve_path(self.data["container"]["research_root"]))
        source = research / (".env-team" if self.data["claude-teams"] else ".env-individual")
        target = research / ".env"
        if not source.is_file():
            if not (self.data["container"]["enabled"] or self.data["run"]["debugger_in_arvo"]):
                return
            raise FileNotFoundError(f"Claude environment file is missing: {source}")
        with tempfile.NamedTemporaryFile(dir=research, prefix=".env-", delete=False) as temporary:
            temporary_path = Path(temporary.name)
        try:
            shutil.copyfile(source, temporary_path)
            temporary_path.chmod(source.stat().st_mode & 0o777)
            temporary_path.replace(target)
        finally:
            temporary_path.unlink(missing_ok=True)

    def _check(self) -> None:
        """Fail at load time on anything misplaced, misspelled or mistyped (never silently ignore)."""
        def fail(msg: str):
            raise ValueError(f"{self.path or 'settings'}: {msg}")
        d = self.data
        if not isinstance(d["project_root"], str):
            fail("project_root must be a string")
        if not isinstance(d["claude-teams"], bool):
            fail("claude-teams must be true or false")
        if extra := set(d) - set(DEFAULTS):
            fail(f"unknown section(s): {', '.join(sorted(extra))}")
        for section in ("agents", "codex", "claude", "builder", "run", "roles", "container", "nlip", "fuzz"):
            if not isinstance(d[section], dict):
                fail(f"[{section}] must be a table")
        for section, allowed in (("agents", {"backend", "timeout"}), ("codex", BACKEND_KEYS["codex"]),
                                 ("claude", BACKEND_KEYS["claude"]), ("builder", ROLE_KEYS), ("run", set(DEFAULTS["run"])),
                                 ("container", set(DEFAULTS["container"])), ("nlip", set(DEFAULTS["nlip"])),
                                 ("fuzz", set(DEFAULTS["fuzz"]))):
            if extra := set(d[section]) - allowed:
                fail(f"[{section}] unknown key(s): {', '.join(sorted(extra))}")
        if extra := set(d["roles"]) - set(AGENT_ROLES):
            fail(f"unknown role(s) {', '.join(sorted(extra))}; roles are {', '.join(AGENT_ROLES)} "
                 "(the builder is configured in [builder])")
        if d["agents"].get("backend") not in BACKENDS:
            fail(f"agents.backend = {d['agents'].get('backend')!r}; expected one of {BACKENDS}")
        for backend in BACKENDS:
            self._check_options(f"[{backend}]", backend, d[backend], fail)
        specs = [("builder", d["builder"], 3600)] + [(f"roles.{r}", v, MAX_AGENT_TIMEOUT) for r, v in d["roles"].items()]
        for name, spec, max_timeout in [("agents", d["agents"], MAX_AGENT_TIMEOUT)] + specs:
            if not isinstance(spec, dict):
                fail(f"[{name}] must be a table ([roles.<role>] with keys), got {type(spec).__name__}")
            backend = spec.get("backend") or d["agents"]["backend"]
            if backend not in BACKENDS:
                fail(f"{name}.backend = {spec.get('backend')!r}; expected one of {BACKENDS}")
            timeout = spec.get("timeout")
            if timeout is not None and (not isinstance(timeout, int) or isinstance(timeout, bool)
                                        or not 1 <= timeout <= max_timeout):
                fail(f"{name}.timeout = {timeout!r}; must be an integer 1..{max_timeout}")
            if name.startswith("roles.") and (extra := set(spec) - ROLE_KEYS):
                fail(f"[{name}] unknown key(s): {', '.join(sorted(extra))}")
            if name != "agents":
                other = (ROLE_KEYS - {"backend", "timeout"} - BACKEND_KEYS[backend]) & set(spec)
                if other:
                    fail(f"[{name}] runs on {backend} but sets {', '.join(sorted(other))} (options of the other backend)")
                self._check_options(f"[{name}]", backend, spec, fail)
        run = d["run"]
        for key in ("total_budget", "jobs"):
            if not isinstance(run[key], int) or isinstance(run[key], bool) or run[key] < 1:
                fail(f"run.{key} = {run[key]!r}; must be a positive integer")
        if not isinstance(run["builder"], bool):
            fail(f"run.builder = {run['builder']!r}; must be true or false")
        if not isinstance(run["debugger_in_arvo"], bool):
            fail(f"run.debugger_in_arvo = {run['debugger_in_arvo']!r}; must be true or false")
        if run["debugger_in_arvo"] and self.role("debugger")["backend"] != "claude":
            fail("run.debugger_in_arvo requires the debugger role to use Claude")
        fuzz = d["fuzz"]
        if not isinstance(fuzz["enabled"], bool):
            fail(f"fuzz.enabled = {fuzz['enabled']!r}; must be true or false")
        for key in ("max_targets", "cpus_per_target"):
            if not isinstance(fuzz[key], int) or isinstance(fuzz[key], bool) or not 1 <= fuzz[key] <= 16:
                fail(f"fuzz.{key} = {fuzz[key]!r}; must be an integer 1..16")
        n = d["nlip"]
        for key in ("conversations", "peer_requests", "live_requests"):
            if not isinstance(n[key], bool):
                fail(f"nlip.{key} = {n[key]!r}; must be true or false")
        for key, top in (("max_requests_per_turn", 8), ("live_request_budget", 500)):
            if not isinstance(n[key], int) or isinstance(n[key], bool) or not 0 <= n[key] <= top:
                fail(f"nlip.{key} = {n[key]!r}; must be an integer 0..{top}")
        c = d["container"]
        if not isinstance(c["enabled"], bool):
            fail(f"container.enabled = {c['enabled']!r}; must be true or false")
        if not isinstance(c["timeout"], int) or isinstance(c["timeout"], bool) or c["timeout"] < 0:
            fail(f"container.timeout = {c['timeout']!r}; seconds, 0 = the whole attempt budget")
        if c["effort"] and c["effort"] not in EFFORTS["claude"]:
            fail(f"container.effort = {c['effort']!r}; claude accepts {', '.join(sorted(EFFORTS['claude']))}")
        if c["egress"] not in ("allowlist", "open"):
            fail(f"container.egress = {c['egress']!r}; expected 'allowlist' (API-only proxy, as the nogt reviews) or 'open'")
        for key in ("model", "effort", "claude_dir", "env_file", "git_cut_script", "network", "research_root"):
            if not isinstance(c[key], str):
                fail(f"container.{key} must be a string")

    @staticmethod
    def _check_options(name: str, backend: str, spec: dict, fail) -> None:
        for key in ("model", "effort", "cyber", "home", "config_dir", "bin"):
            if key in spec and not isinstance(spec[key], str):
                fail(f"{name} {key} must be a string")
        if spec.get("effort") and spec["effort"] not in EFFORTS[backend]:
            fail(f"{name} effort = {spec['effort']!r}; {backend} accepts {', '.join(sorted(EFFORTS[backend]))}")
        if spec.get("cyber") and spec["cyber"] not in CYBERS:
            fail(f"{name} cyber = {spec['cyber']!r}; expected one of {', '.join(sorted(CYBERS))}")
        if "extra_args" in spec and not (isinstance(spec["extra_args"], list)
                                         and all(isinstance(a, str) for a in spec["extra_args"])):
            fail(f"{name} extra_args must be a list of strings, e.g. [\"--max-turns\", \"80\"]")

    def role(self, role: str) -> dict:
        """Resolved backend options for one role ('builder' included)."""
        base = self.data["agents"]
        over = self.data["builder"] if role == "builder" else self.data["roles"].get(role, {})
        backend = over.get("backend") or base["backend"]
        opts = dict(self.data[backend])
        # A role value replaces the backend default, "" included (e.g. home = "" -> default ~/.codex).
        opts.update({k: v for k, v in over.items() if k in BACKEND_KEYS[backend] and v is not None})
        if backend == "claude" and self.data["claude-teams"]:
            opts["config_dir"] = "~/.claude-team"
        opts["backend"] = backend
        opts["timeout"] = int(over["timeout"] if over.get("timeout") is not None else base["timeout"])
        return opts

    def backend_args(self, role: str) -> list[str]:
        """CLI arguments for examples/llm_agent.py and codex_builder.py."""
        o = self.role(role)
        args = ["--backend", o["backend"], "--model", o["model"], "--timeout", str(o["timeout"])]
        if o.get("effort"):          # "" = backend default (claude: no --effort flag)
            args += ["--effort", o["effort"]]
        if o["backend"] == "codex":
            args += ["--cyber", o["cyber"]]
            if o.get("home"):
                args += ["--home", os.path.expanduser(o["home"])]
        else:
            args += ["--claude-bin", self.resolve_path(o["bin"], bare_as_is=True)]
            if o.get("config_dir"):
                args += ["--home", os.path.expanduser(o["config_dir"])]
            for extra in o.get("extra_args") or []:
                args += [f"--extra-arg={extra}"]
        return args

    def agent_config(self, role: str, log_root: Path) -> dict:
        """The case.json `agents[role]` entry: command + timeout (validator waits a bit longer)."""
        o = self.role(role)
        return {"command": [sys.executable, str(AGENT_SCRIPT), *self.backend_args(role), "--log-root", str(log_root)],
                "timeout": o["timeout"] + 30}


    def debugger_container_config(self, *, image: str, project: str, fuzzers: Path, patch: Path,
                                  poc: Path, run_dir: Path, log_root: Path) -> dict:
        """One NLIP debugger turn at a time in the ARVO image; no independent container agent."""
        role = self.role("debugger")
        if role["backend"] != "claude":
            raise ValueError("ARVO debugger requires the Claude backend")
        c = self.data["container"]
        cmd = [sys.executable, str(ARVO_DEBUGGER_SCRIPT), "--image", image, "--project", project,
               "--fuzzers", str(fuzzers), "--patch", str(patch), "--poc", str(poc),
               "--run-dir", str(run_dir), "--log-root", str(log_root),
               "--claude-dir", self.resolve_path(c["claude_dir"]),
               "--env-file", self.resolve_path(c["env_file"]),
               "--research-root", self.resolve_path(c["research_root"]),
               "--egress", c["egress"], "--network", c["network"], "--cpus", str(c["cpus"]),
               "--model", role["model"], "--timeout", str(role["timeout"])]
        if role.get("effort"):
            cmd += ["--effort", role["effort"]]
        if self.data["claude-teams"]:
            cmd += ["--team-config-dir", os.path.expanduser("~/.claude-team")]
        if c["git_cut_script"]:
            cmd += ["--git-cut-script", self.resolve_path(c["git_cut_script"])]
        for extra in role.get("extra_args") or []:
            cmd += [f"--extra-arg={extra}"]
        return {"command": cmd, "timeout": role["timeout"] + 30}


    def fuzz_command(self, *, image: str, fuzzers: Path, poc: Path, out_dir: Path,
                     default_target: str, budget: int) -> list[str] | None:
        """A model-free ARVO fuzz campaign, parallel to the NLIP analysis loop."""
        f = self.data["fuzz"]
        if not f["enabled"]:
            return None
        return [sys.executable, str(ARVO_FUZZ_SCRIPT), "--image", image,
                "--fuzzers", str(fuzzers), "--poc", str(poc), "--out-dir", str(out_dir),
                "--default-target", default_target, "--seconds", str(budget),
                "--max-targets", str(f["max_targets"]),
                "--cpus-per-target", str(f["cpus_per_target"])]

    def container_config(self, *, image: str, project: str, fuzzers: Path, patch: Path,
                         log_root: Path, budget: int) -> dict | None:
        """case.json `agents.container` entry, or None when [container] enabled = false."""
        c = self.data["container"]
        if not c["enabled"]:
            return None
        timeout = min(c["timeout"] or budget, budget)
        cmd = [sys.executable, str(CONTAINER_SCRIPT), "--image", image, "--project", project,
               "--fuzzers", str(fuzzers), "--patch", str(patch), "--model", c["model"],
               "--claude-dir", self.resolve_path(c["claude_dir"]), "--env-file", self.resolve_path(c["env_file"]),
               "--egress", c["egress"], "--network", c["network"],
               "--research-root", self.resolve_path(c["research_root"]),
               "--cpus", str(c["cpus"]), "--timeout", str(timeout),
               "--log-root", str(log_root)]
        if self.data["claude-teams"]:
            cmd += ["--team-config-dir", os.path.expanduser("~/.claude-team")]
        if c["effort"]:
            cmd += ["--effort", c["effort"]]
        if c["git_cut_script"]:
            cmd += ["--git-cut-script", self.resolve_path(c["git_cut_script"])]
        return {"command": cmd, "timeout": timeout + 300}

    def nlip(self) -> dict:
        """case.json fields for the NLIP collaboration options."""
        return dict(self.data["nlip"])

    def run(self, key: str):
        return self.data["run"][key]

    def describe(self) -> str:
        roles = ["invariant", "dependency", "specification", "pattern", "generator", "debugger", "family", "builder"]
        parts = [f"{r}={self.role(r)['backend']}:{self.role(r)['model']}" for r in roles]
        if self.data["run"]["debugger_in_arvo"]:
            parts[roles.index("debugger")] = f"debugger=claude-in-arvo:{self.role('debugger')['model']}"
        if self.data["container"]["enabled"]:
            parts.append(f"container=claude-in-arvo:{self.data['container']['model']}")
        if self.data["fuzz"]["enabled"]:
            parts.append(f"fuzz=arvo:{self.data['fuzz']['max_targets']}target(s)")
            parts.append(f"fuzz_monitor={self.role('fuzz_monitor')['backend']}:{self.role('fuzz_monitor')['model']}")
        return f"config {self.path or '(built-in defaults)'}: " + " ".join(parts)
