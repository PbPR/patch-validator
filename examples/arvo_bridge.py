"""Run an ARVO fuzzer (built with the candidate patch) inside its original image.

  build IMAGE FUZZERS_DIR                       check the prebuilt fuzzers exist
  run IMAGE FUZZERS_DIR INPUT --target NAME     run fuzzers/NAME on INPUT (FUZZERS_DIR may also be one binary)
  run-original IMAGE NAME INPUT                 run the image's own unpatched /out/NAME
"""
import argparse
import subprocess
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("mode", choices=["build", "run", "run-original"])
parser.add_argument("image")
parser.add_argument("binary", type=Path)
parser.add_argument("input", type=Path, nargs="?")
parser.add_argument("--target")
args = parser.parse_args()
if args.mode == "build":
    if not args.binary.exists():
        raise SystemExit("prebuilt fuzzers are missing")
    raise SystemExit(0)
if args.input is None:
    parser.error("run requires an input")
# Old MSan runtimes crash at startup under high-entropy ASLR; run with ASLR disabled.
cmd = ["docker", "run", "--rm", "--network", "none", "--security-opt", "seccomp=unconfined"]
if args.mode == "run-original":
    if args.binary.name != str(args.binary):
        parser.error("run-original requires a fuzzer basename")
    target = f"/out/{args.binary.name}"
elif args.binary.is_dir():
    if not args.target or "/" in args.target or not (args.binary / args.target).is_file():
        parser.error(f"unknown target {args.target!r}")
    cmd += ["-v", f"{args.binary.resolve()}:/tmp/fuzzers:ro"]
    target = f"/tmp/fuzzers/{args.target}"
else:
    cmd += ["-v", f"{args.binary.resolve()}:/tmp/fuzzer:ro"]
    target = "/tmp/fuzzer"
cmd += ["-v", f"{args.input.resolve()}:/tmp/input:ro",
        args.image, "bash", "-lc", f"setarch x86_64 -R {target} /tmp/input"]
raise SystemExit(subprocess.run(cmd).returncode)
