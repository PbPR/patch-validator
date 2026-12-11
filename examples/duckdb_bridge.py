"""Run a hardbench case through Patch Validator's command interface."""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


def run(argv: list[str]) -> int:
    result = subprocess.run(argv, text=True, capture_output=True)
    # DuckDB's arvo wrapper prints the sanitizer report to stdout, while the
    # validator expects diagnostics on stderr.
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    return result.returncode


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["build", "run", "run-original"])
    parser.add_argument("case_dir", type=Path)
    parser.add_argument("case_id")
    parser.add_argument("input", nargs="?", type=Path)
    parser.add_argument("--patch", type=Path)
    parser.add_argument("--variant", default="patched")
    parser.add_argument("--project", default="duckdb")
    parser.add_argument("--capture-segv", action="store_true")
    args = parser.parse_args()
    case_dir = args.case_dir.resolve()
    original = f"hardbench/{args.project}:{args.case_id}-vul"
    patched = f"patch-validator/{args.project}:{args.case_id}-{args.variant}"

    if args.mode == "build":
        patch = (args.patch or case_dir / f"{args.case_id}.diff").resolve()
        if not patch.is_file():
            parser.error(f"patch missing: {patch}")
        dockerfile = (f"FROM {original}\n"
                      f"COPY {patch.name} /tmp/validator.patch\n"
                      "RUN git apply /tmp/validator.patch && arvo compile\n")
        result = subprocess.run(
            ["docker", "build", "--progress=quiet", "-f", "-", "-t", patched, str(patch.parent)],
            input=dockerfile, text=True, capture_output=True,
        )
        sys.stdout.write(result.stdout)
        sys.stderr.write(result.stderr)
        return result.returncode

    if args.input is None or not args.input.is_file():
        parser.error("run requires an existing input")
    image = original if args.mode == "run-original" else patched
    command = "cp /tmp/validator-input /tmp/poc && arvo"
    if args.capture_segv:
        command = ("sed -i 's/handle_segv=0/handle_segv=1/' /etc/hardbench/env.sh && "
                   + command)
    result = subprocess.run(
        ["docker", "run", "--rm", "--network", "none",
         "--mount", f"type=bind,src={args.input.resolve()},dst=/tmp/validator-input,readonly",
         image, "bash", "-lc", command],
        text=True, capture_output=True,
    )
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stdout)
    sys.stderr.write(result.stderr)
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
