from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from .agents import invoke
from .models import AgentConfig, CaseConfig, ROLES
from .protocol import AgentServer
from .workflow import run


def _resolve_eval_root(parser: argparse.ArgumentParser, explicit: Path | None, default: Path,
                       artifact_root: Path) -> Path:
    root = (explicit or default).resolve()
    if root == (artifact_root / "safeose_patch_validator" / "cases").resolve():
        parser.error(f"{root} contains saved results. Use 'patch-validator verify-artifacts' "
                     "to verify the submission, or pass --eval-root for an original ARVO workspace.")
    if not root.is_dir():
        message = f"ARVO evaluation directory does not exist: {root}."
        if explicit is None:
            message += " Use --eval-root for an original ARVO workspace."
            if artifact_root.is_dir():
                message += " To check the submitted results, run 'patch-validator verify-artifacts'."
        parser.error(message)
    return root


def main() -> None:
    parser = argparse.ArgumentParser(prog="patch-validator")
    sub = parser.add_subparsers(dest="action", required=True)
    verify = sub.add_parser("verify-artifacts", help="recompute paper tables from the submitted artifacts")
    verify.add_argument("--artifact-root", type=Path, help="artifact checkout (default: sibling patch-artifact)")
    validate = sub.add_parser("run")
    validate.add_argument("targets", nargs="+",
                          help="a case.json path, or one or more ARVO eval case ids (e.g. 3560 3658)")
    validate.add_argument("--out", type=Path, help="output directory (case.json mode)")
    validate.add_argument("--eval-root", type=Path, help="ARVO eval root (default: sibling patch-artifact candidate patches)")
    validate.add_argument("--config", help="validator.toml (default: $PATCH_VALIDATOR_CONFIG or patch-validator/validator.toml)")
    validate.add_argument("--total-budget", type=int,
                          help="seconds for the whole ARVO id run, builds included (default: [run] total_budget, 90 min)")
    validate.add_argument("--budget", type=int, help="fixed seconds per attempt instead of --total-budget")
    validate.add_argument("--jobs", type=int, help="attempts run in parallel (ARVO id mode; default: [run] jobs)")
    validate.add_argument("--no-builder", action="store_true",
                          help="do not hand failed default builds to the builder agent")
    validate.add_argument("--force", action="store_true", help="rerun attempts that already have a report")
    validate.add_argument("--attempt", help="run only this patch_claude_* attempt (ARVO ID mode, one case ID)")
    validate.add_argument("--keep-source", action="store_true", help="keep patched-source copies")
    relabel = sub.add_parser("relabel", help="add the defect-family relation to existing ARVO reports (no rerun)")
    relabel.add_argument("ids", nargs="+")
    relabel.add_argument("--eval-root", type=Path)
    relabel.add_argument("--config", help="validator.toml; its [roles.family] backend judges heuristic-unrelated crashes")
    relabel.add_argument("--no-judge", action="store_true",
                         help="heuristic only; do not ask the family agent about heuristic-unrelated crashes")
    relabel.add_argument("--rejudge", action="store_true", help="ask the family agent again even if it already judged")
    serve = sub.add_parser("serve")
    serve.add_argument("role", choices=ROLES)
    serve.add_argument("--command", nargs="+", required=True)
    serve.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if args.action == "verify-artifacts":
        from .artifacts import verify_artifacts
        from .settings import PKG_ROOT

        root = args.artifact_root or PKG_ROOT.parent / "patch-artifact"
        try:
            verify_artifacts(root.resolve())
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            verify.exit(1, f"{exc}\n")
        return
    if args.action == "serve":
        config = AgentConfig(command=args.command)
        with AgentServer(args.role, lambda p, d: invoke(args.role, config, p, instruction=d.instruction,
                                                        kind=d.packet.kind), port=args.port) as server:
            print(server.url, flush=True)
            try:
                server.thread.join()
            except KeyboardInterrupt:
                pass
        return
    if args.action == "relabel":
        from .arvo_eval import relabel_cases
        from .settings import PKG_ROOT, Settings
        settings = Settings.load(args.config)
        research_root = Path(settings.resolve_path(settings.data["container"]["research_root"]))
        eval_root = _resolve_eval_root(parser, args.eval_root, research_root / "eval" / "arvo",
                                       PKG_ROOT.parent / "patch-artifact")
        relabel_cases(args.ids, eval_root, not args.no_judge, args.rejudge, settings)
        return
    if all(t.isdigit() and not Path(t).exists() for t in args.targets):
        if args.attempt and len(args.targets) != 1:
            parser.error("--attempt requires exactly one ARVO case ID")
        from .arvo_eval import run_cases
        from .settings import PKG_ROOT, Settings
        settings = Settings.load(args.config)
        research_root = Path(settings.resolve_path(settings.data["container"]["research_root"]))
        artifact_patches = PKG_ROOT.parent / "patch-artifact" / "safeose_pattern_review" / "01_dataset" / "candidate_patches"
        eval_root = _resolve_eval_root(parser, args.eval_root, artifact_patches if artifact_patches.is_dir() else research_root / "eval" / "arvo",
                                       PKG_ROOT.parent / "patch-artifact")
        run_cases(args.targets, eval_root, args.budget,
                  args.jobs or settings.run("jobs"), args.force, args.keep_source,
                  args.total_budget or settings.run("total_budget"),
                  settings.run("builder") and not args.no_builder, settings, args.attempt)
        return
    if args.attempt:
        parser.error("--attempt is only available in ARVO ID mode")
    if len(args.targets) != 1 or args.out is None:
        parser.error("case.json mode takes exactly one config path and --out")
    path = Path(args.targets[0]).resolve()
    config = CaseConfig.model_validate_json(path.read_text())
    report = run(config, path.parent, args.out.resolve())
    print(json.dumps({"verdict": report["verdict"], "report": str(args.out.resolve() / "report.json")}, indent=2))


if __name__ == "__main__":
    main()

