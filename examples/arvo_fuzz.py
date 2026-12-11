"""Run ARVO fuzzers beside the NLIP loop, detecting their execution driver.

No model is involved in fuzzing. Crash artifacts are written for the validator
to confirm independently; a STOP file terminates every target container.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import signal
import subprocess
import threading
import time
import uuid
from pathlib import Path


def detect_driver(binary: Path, image: str, fuzzers: Path) -> str:
    """Identify the executable driver, not just the LLVMFuzzerTestOneInput callback."""
    try:
        symbols = subprocess.run(["nm", str(binary)], capture_output=True, text=True, timeout=20)
        if symbols.returncode == 0 and ("__afl_area_ptr" in symbols.stdout or
                                        "__afl_auto_init" in symbols.stdout):
            return "afl"
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        probe = subprocess.run(
            ["docker", "run", "--rm", "--network", "none",
             "-v", f"{fuzzers.resolve()}:/tmp/fuzzers:ro", image,
             "bash", "-lc", f"{shlex.quote('/tmp/fuzzers/' + binary.name)} -help=1"],
            capture_output=True, text=True, timeout=10)
        output = probe.stdout + probe.stderr
        if probe.returncode == 0 and ("libFuzzer" in output or "max_total_time" in output):
            return "libfuzzer"
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "unknown"


def fuzz_command(args, target: str, corpus: Path, findings: Path, artifacts: Path,
                 name: str, driver: str) -> list[str]:
    command = ["docker", "run", "--rm", "--name", name, "--network", "none",
               "--security-opt", "seccomp=unconfined", f"--cpus={args.cpus_per_target}",
               "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
               "-e", "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=0",
               "-v", f"{args.fuzzers.resolve()}:/tmp/fuzzers:ro",
               "-v", f"{corpus}:/corpus"]
    if driver == "afl":
        command += ["-e", "AFL_SKIP_CPUFREQ=1", "-e", "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1",
                    "-e", "AFL_NO_UI=1", "-v", f"{findings}:/findings", args.image, "bash", "-lc",
                    f"setarch x86_64 -R /out/afl-fuzz -i /corpus -o /findings "
                    f"-V {args.seconds} -m none -t 2000 -- "
                    f"{shlex.quote('/tmp/fuzzers/' + target)} @@"]
    elif driver == "libfuzzer":
        command += ["-v", f"{artifacts}:/artifacts", args.image, "bash", "-lc",
                    f"setarch x86_64 -R {shlex.quote('/tmp/fuzzers/' + target)} "
                    f"-max_total_time={args.seconds} -timeout=5 "
                    "-artifact_prefix=/artifacts/ /corpus"]
    else:
        raise ValueError(f"unsupported fuzz driver: {driver}")
    return command


def startup_ok(proc: subprocess.Popen, driver: str, findings: Path,
               stdout_path: Path, stderr_path: Path, stop: Path, seconds: int) -> bool:
    """A zero exit code alone is not evidence that a fuzz loop started."""
    until = time.monotonic() + min(12, max(3, seconds))
    while time.monotonic() < until and not stop.exists():
        if driver == "afl":
            stats = findings / "default" / "fuzzer_stats"
            try:
                if "execs_done" in stats.read_text(errors="replace"):
                    return True
            except OSError:
                pass
        else:
            output = stdout_path.read_text(errors="replace") + stderr_path.read_text(errors="replace")
            if any(marker in output for marker in ("INITED", "INFO: Loaded", "INFO: Running with", "libFuzzer")):
                return True
        if proc.poll() is not None:
            return False
        time.sleep(0.25)
    return stop.exists()


def stop_container(name: str, proc: subprocess.Popen) -> None:
    subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True, timeout=30)
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--image", required=True)
    p.add_argument("--fuzzers", type=Path, required=True)
    p.add_argument("--poc", type=Path, required=True)
    p.add_argument("--out-dir", type=Path, required=True)
    p.add_argument("--seconds", type=int, required=True)
    p.add_argument("--max-targets", type=int, default=1)
    p.add_argument("--cpus-per-target", type=int, default=1)
    p.add_argument("--default-target", required=True)
    args = p.parse_args()
    targets = [args.default_target] + sorted(
        path.name for path in args.fuzzers.iterdir()
        if path.is_file() and path.name != args.default_target)
    targets = [target for target in targets if (args.fuzzers / target).is_file()][:args.max_targets]
    if not targets:
        raise ValueError("no ARVO fuzz target found")
    out = args.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    stop = out / "STOP"
    if stop.exists():
        return
    active: list[tuple[str, subprocess.Popen, object, object, str, str]] = []
    drivers: dict[str, str] = {}
    attempts: dict[str, list[dict]] = {}
    failed_targets: list[str] = []
    done = threading.Event()

    def terminate(_signum=None, _frame=None):
        done.set()
        stop.touch()

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    try:
        for target in targets:
            if stop.exists():
                break
            corpus = out / "corpus" / target
            findings = out / "findings" / target
            artifacts = out / "artifacts" / target
            for directory in (corpus, findings, artifacts):
                directory.mkdir(parents=True, exist_ok=True)
            if target == args.default_target and args.poc.is_file() and args.poc.stat().st_size:
                shutil.copyfile(args.poc, corpus / "original-poc")
            preferred = detect_driver(args.fuzzers / target, args.image, args.fuzzers)
            choices = ([preferred, "libfuzzer" if preferred == "afl" else "afl"]
                       if preferred != "unknown" else ["afl", "libfuzzer"])
            attempts[target] = []
            for driver in choices:
                if stop.exists():
                    break
                name = "pv-fuzz-" + uuid.uuid4().hex[:12]
                cmd = fuzz_command(args, target, corpus, findings, artifacts, name, driver)
                (out / f"{target}.{driver}.command.json").write_text(json.dumps(cmd, indent=2))
                stdout_path = out / f"{target}.{driver}.stdout.log"
                stderr_path = out / f"{target}.{driver}.stderr.log"
                stdout = open(stdout_path, "w")
                stderr = open(stderr_path, "w")
                try:
                    proc = subprocess.Popen(cmd, stdout=stdout, stderr=stderr, start_new_session=True)
                except Exception:
                    stdout.close()
                    stderr.close()
                    raise
                if startup_ok(proc, driver, findings, stdout_path, stderr_path, stop, args.seconds):
                    active.append((name, proc, stdout, stderr, target, driver))
                    drivers[target] = driver
                    attempts[target].append({"driver": driver, "started": True})
                    break
                stop_container(name, proc)
                stdout.close()
                stderr.close()
                attempts[target].append({"driver": driver, "started": False,
                                         "returncode": proc.returncode,
                                         "output_tail": (stdout_path.read_text(errors="replace") +
                                                         stderr_path.read_text(errors="replace"))[-500:]})
            if target not in drivers and not stop.exists():
                print(f"ARVO fuzz target {target}: no supported driver started", flush=True)
        until = time.monotonic() + args.seconds + 10
        while active and not done.wait(1) and not stop.exists() and time.monotonic() < until:
            if all(proc.poll() is not None for _, proc, _, _, _, _ in active):
                break
    finally:
        for name, proc, stdout, stderr, _, _ in active:
            stop_container(name, proc)
            stdout.close()
            stderr.close()
        returncodes = {target: proc.returncode for _, proc, _, _, target, _ in active}
        artifact_counts = {target: (
            len(list((out / "findings" / target / "default" / "crashes").glob("id:*"))) +
            len(list((out / "artifacts" / target).glob("*")))) for target in targets}
        if not stop.exists():
            failed_targets = [target for target in targets if target not in drivers or
                              (returncodes.get(target) not in (0, None) and artifact_counts[target] == 0)]
        (out / "status.json").write_text(json.dumps({
            "targets": targets, "drivers": drivers, "startup_attempts": attempts,
            "returncodes": returncodes, "artifacts": artifact_counts,
            "failed_targets": failed_targets, "stopped": stop.exists()}, indent=2))
    if failed_targets:
        raise RuntimeError(f"ARVO fuzzing failed for {', '.join(failed_targets)}; inspect status.json and startup logs")


if __name__ == "__main__":
    main()
