"""Return per-input source breakpoint reachability from a debug-symbol fuzzer."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("input", type=Path)
    parser.add_argument("--breakpoint", action="append", default=[],
                        help="LABEL=GDB_LOCATION, e.g. resize=xml-tree.c:1487")
    parser.add_argument("--timeout", type=int, default=20)
    args = parser.parse_args()
    targets = {}
    for spec in args.breakpoint:
        label, sep, location = spec.partition("=")
        if not sep or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", label):
            parser.error("breakpoints must be LABEL=LOCATION")
        if not re.fullmatch(r"[A-Za-z0-9_./:+<>-]+", location):
            parser.error("unsupported breakpoint location")
        targets[label] = location
    if not targets:
        parser.error("at least one --breakpoint is required")
    if not args.binary.is_file() or not args.input.is_file():
        parser.error("binary and input must exist")
    with tempfile.TemporaryDirectory() as directory:
        script = Path(directory) / "probe.gdb"
        lines = ["set pagination off", "set confirm off", "set print inferior-events off",
                 "set disable-randomization off"]
        for label, location in targets.items():
            lines += [f"break {location}", "commands", "silent",
                      f'printf "PV_REACH:{label}\\n"', "continue", "end"]
        lines += ["run", "quit"]
        script.write_text("\n".join(lines) + "\n")
        try:
            result = subprocess.run(["gdb", "-nx", "-nh", "-q", "-batch", "-x", str(script),
                                     "--args", str(args.binary.resolve()), str(args.input.resolve())],
                                    capture_output=True, text=True, timeout=args.timeout)
            output = result.stdout + result.stderr
            reached = {label: f"PV_REACH:{label}" in output for label in targets}
            missing = [label for label, location in targets.items()
                       if f"{location}" in output and "not defined" in output]
            print(json.dumps({"status": "ok" if not missing else "breakpoint_error",
                              "reached": reached, "breakpoints": targets,
                              "exit_code": result.returncode,
                              "diagnostic": output[-1200:] if missing else ""}))
        except subprocess.TimeoutExpired:
            print(json.dumps({"status": "timeout", "reached": {}, "breakpoints": targets}))


if __name__ == "__main__":
    main()
