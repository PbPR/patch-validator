"""Ask another agent (or the runner) directly over NLIP, from inside an agent's shell.

    pv_ask.py <role|runner> "<question>" [--input-file F] [--target T]

The validator sets PV_ROUTER_URL, PV_RUN_ID, PV_ROLE and PV_DEPTH for agents it starts. The
message goes to the coordinator's Router, which checks the run, sender, target, depth limit and
budget, delivers it, and returns the recipient's answer; the exchange is logged in nlip.jsonl.
`runner` executes --input-file on the patched target (a crash is confirmed and family-checked).
Prints the answer payload as JSON; exits 1 with the refusal reason on error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from patch_validator.protocol import envelope, post, request_packet  # noqa: E402


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("to", help="runner, invariant, dependency, specification, pattern, generator, debugger or family")
    p.add_argument("question")
    p.add_argument("--input-file", type=Path, help="to=runner: input to execute")
    p.add_argument("--target", help="to=runner: fuzz target (default: the case's default target)")
    p.add_argument("--timeout", type=int, default=900)
    args = p.parse_args()
    try:
        router, run_id, role = os.environ["PV_ROUTER_URL"], os.environ["PV_RUN_ID"], os.environ["PV_ROLE"]
    except KeyError as exc:
        raise SystemExit(f"pv_ask: {exc.args[0]} is not set (only agents started by the validator can ask)")
    payload: dict = {"ask": args.question, "_token": os.environ.get("PV_TOKEN", "")}
    if args.input_file:
        data = args.input_file.read_bytes()
        if len(data) > 1_048_576:
            raise SystemExit("pv_ask: input exceeds 1 MiB")
        payload["input_hex"] = data.hex()
    if args.target:
        payload["target"] = args.target
    packet = request_packet(run_id, role, args.to, payload, kind="request", depth=int(os.environ.get("PV_DEPTH", "1")))
    try:
        _, answer = post(router, envelope(args.question, packet), args.timeout)
    except Exception as exc:
        print(json.dumps({"error": str(exc)[:500]}))
        sys.exit(1)
    if answer.in_reply_to != packet.request_id or answer.kind != "answer":
        print(json.dumps({"error": "response correlation mismatch"}))
        sys.exit(1)
    print(json.dumps(answer.payload, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
