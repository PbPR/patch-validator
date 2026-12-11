"""Builder agent (Codex or Claude Code): build an ARVO fuzzer with a candidate patch when the default `arvo compile` fails.

The agent gets a running container (patch already applied, stale fuzzer removed) and a shell.
It may change the build environment/commands, but the result is accepted only if:
  * the candidate patch is still applied exactly (reverse dry-run applies cleanly),
  * /out/<fuzzer> was rebuilt (exists and differs from the image's original binary).
On success the patched fuzzers are copied to <out-dir>/fuzzers.tmp/ and the process exits 0.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from patch_validator.arvo_eval import SNAPSHOT_ORIG, collect_script  # noqa: E402
from patch_validator.llm_backends import parse_json_object, run_turn  # noqa: E402


def sh(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, capture_output=True, **kw)


def dexec(cid: str, script: str, **kw) -> subprocess.CompletedProcess:
    return sh(["docker", "exec", cid, "bash", "-c", script], **kw)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--image", required=True)
    p.add_argument("--project", required=True)
    p.add_argument("--fuzzer", required=True)
    p.add_argument("--patch", type=Path, required=True)
    p.add_argument("--out-dir", type=Path, required=True)
    p.add_argument("--build-log", type=Path, required=True, help="log of the failed default build")
    p.add_argument("--backend", default="codex", choices=["codex", "claude"])
    p.add_argument("--model", help="default: gpt-6-sol (codex) / claude-opus-5-5 (claude)")
    p.add_argument("--home", help="CODEX_HOME (codex) or CLAUDE_CONFIG_DIR (claude)")
    p.add_argument("--claude-bin", default="claude")
    p.add_argument("--extra-arg", action="append", default=[])
    p.add_argument("--cyber", default="daybreak_blue", choices=["standard", "daybreak_blue", "daybreak_red"])
    p.add_argument("--effort", help="default: medium (codex) / Claude Code default, no --effort flag (claude)")
    p.add_argument("--timeout", type=int, default=1500)
    args = p.parse_args()
    args.model = args.model or ("gpt-6-sol" if args.backend == "codex" else "claude-opus-5-5")

    log_dir = args.out_dir / "builder"
    workspace = log_dir / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    out_bin = f"/out/{args.fuzzer}"
    src = f"/src/{args.project}"
    result: dict = {"status": "failed", "image": args.image, "fuzzer": args.fuzzer,
                    "backend": args.backend, "model": args.model}

    cid = sh(["docker", "run", "-d", "--network", "none", "--security-opt", "seccomp=unconfined",
              "-v", f"{args.patch.resolve()}:/tmp/cand.diff:ro", args.image, "sleep", "infinity"],
             check=True).stdout.strip()
    try:
        orig_sha = dexec(cid, f"sha256sum {out_bin} | cut -d' ' -f1").stdout.strip()
        dexec(cid, SNAPSHOT_ORIG)
        prep = dexec(cid, f"cd {src} && patch -p1 --batch < /tmp/cand.diff && rm -f {out_bin}")
        if prep.returncode != 0:
            result["detail"] = "candidate patch does not apply: " + prep.stdout + prep.stderr
            return
        failed_tail = "\n".join(args.build_log.read_text(errors="replace").splitlines()[-150:])
        prompt = (
            "You are the BUILDER role in a patch-validation study. Your only job is to produce a "
            f"working sanitizer build of the fuzzer {out_bin} from the PATCHED source in a Docker container.\n\n"
            f"Container id: {cid} (already running). Run commands in it with:\n"
            f"  docker exec {cid} bash -c '<command>'\n"
            f"Image: {args.image}. Project source: {src} (the candidate patch /tmp/cand.diff is ALREADY applied). "
            f"The image's default build command is `arvo compile` (it runs the OSS-Fuzz build.sh with the "
            f"image's sanitizer flags) and writes {out_bin}. {out_bin} has been deleted; you must rebuild it.\n\n"
            "The default build (`setarch x86_64 -R arvo compile`, seccomp unconfined, no network) FAILED. "
            "Last lines of its log:\n```\n" + failed_tail + "\n```\n\n"
            "Rules:\n"
            "- Keep the image's sanitizer and fuzzing engine. Do not disable sanitizers or instrumentation.\n"
            f"- Do NOT change the semantics of the patched code. The candidate patch must remain applied "
            f"exactly; `cd {src} && patch -p1 -R --dry-run < /tmp/cand.diff` must still succeed. "
            "Fixing the build environment, build scripts, configure flags, or tool crashes is fine. "
            "If the patch itself does not compile, do not fix it: report status=patch_does_not_compile.\n"
            "- The container has no network. Old MSan runtimes may segfault under high-entropy ASLR; "
            "`setarch x86_64 -R` before a command disables ASLR for it.\n"
            "- Build helper programs run during the build (e.g. encoder_list) can crash and silently skip "
            "targets; make sure the requested fuzzer is actually rebuilt.\n"
            "- Do not touch anything outside this container except your current working directory.\n\n"
            f"When {out_bin} exists, run it once on /tmp/poc inside the container (with setarch -R) to confirm "
            "it executes. Then reply with exactly one JSON object, no markdown:\n"
            '{"status": "built" | "patch_does_not_compile" | "failed", "summary": "string", '
            '"steps": ["commands/changes that made the build work"]}'
        )
        (log_dir / "prompt.txt").write_text(prompt)
        started = time.time()
        raw = ""
        try:
            raw = run_turn(args.backend, prompt, workspace, log_dir, writable=True, timeout=args.timeout,
                           model=args.model, effort=args.effort, cyber=args.cyber, home=args.home,
                           claude_bin=args.claude_bin, extra_args=args.extra_arg)
        except Exception as exc:  # timeout/transport: still check whether a build was produced
            result["agent_error"] = repr(exc)
        (log_dir / "answer.txt").write_text(raw)
        try:
            result["agent"] = parse_json_object(raw)
        except (json.JSONDecodeError, ValueError):
            result["agent"] = {"raw": raw[-2000:]}
        result["agent_seconds"] = int(time.time() - started)

        # Independent verification; the agent's claim alone is not trusted.
        patched = dexec(cid, f"cd {src} && patch -p1 -R --dry-run --batch < /tmp/cand.diff").returncode == 0
        new_sha = dexec(cid, f"test -f {out_bin} && sha256sum {out_bin} | cut -d' ' -f1").stdout.strip()
        result.update(patch_still_applied=patched, original_sha256=orig_sha, built_sha256=new_sha or None)
        if not patched:
            result["detail"] = "candidate patch no longer applied exactly"
        elif not new_sha:
            result["detail"] = f"{out_bin} not produced"
        elif new_sha == orig_sha:
            result["detail"] = f"{out_bin} identical to the unpatched original (stale binary)"
        else:
            collected = dexec(cid, "export HOST_UID=$(id -u) HOST_GID=$(id -g); " + collect_script(args.fuzzer).replace("/hostout", "/tmp/hostout"))
            if collected.returncode != 0:
                result["detail"] = "collecting patched fuzzers failed: " + collected.stderr
            else:
                shutil.rmtree(args.out_dir / "fuzzers.tmp", ignore_errors=True)
                sh(["docker", "cp", f"{cid}:/tmp/hostout/fuzzers.tmp", str(args.out_dir / "fuzzers.tmp")], check=True)
                result["status"] = "built"
    finally:
        sh(["docker", "rm", "-f", cid])
        (log_dir / "result.json").write_text(json.dumps(result, indent=2))
        print(json.dumps({k: result.get(k) for k in ("status", "detail")}))
        sys.exit(0 if result["status"] == "built" else 1)


if __name__ == "__main__":
    main()
