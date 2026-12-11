"""Is a confirmed crash on the patched target the same defect family as the original bug?

A sanitizer failure anywhere in the patched program is not, by itself, evidence that the
patch is incomplete: fuzzer targets often carry unrelated pre-existing bugs. This compares
the new diagnostic with the original PoC's diagnostic (no ground truth is used):

  same_site    same sanitizer/bug kind and the same top source location as the original
  same_family  same bug kind and (same sink function, same origin of the bad value, the same
               uninitialized local in a copy-pasted sibling function, or a shared chain of sink frames)
  unrelated    none of the above: most likely a different, pre-existing defect. The workflow
               then asks the `family` agent to compare root causes in the source (see
               judge_family); a heuristic "unrelated" is only a first pass.
  unknown      the original diagnostic was not captured, so nothing can be compared
"""
from __future__ import annotations

import re

FRAME = re.compile(r"#\d+ 0x[0-9a-f]+ in (\S+) (\S+)")
# Local names too common to suggest a copy-pasted sibling on their own.
GENERIC_VARS = {"buf", "buffer", "data", "tmp", "temp", "value", "result", "ret", "len", "size",
                "str", "string", "line", "name", "info", "args", "argv", "status", "count", "index"}
RUNTIME = ("compiler-rt", "/libfuzzer/", "libc.so", "libc++", "LLVMFuzzerTestOneInput", "fuzzer::", "main ", "_start")


def _frames(block: str) -> list[tuple[str, str]]:
    out = []
    for func, loc in FRAME.findall(block):
        if any(r in loc or r in func for r in RUNTIME) or func in ("main", "_start", "__libc_start_main"):
            continue
        out.append((func, loc.split("/")[-1]))
    return out


def signature(stderr: str) -> dict | None:
    m = re.search(r"(?:ERROR|WARNING): (\w+Sanitizer): ([\w-]+)", stderr)
    ub = re.search(r"([^\s:]+:\d+(?::\d+)?): runtime error: ([^\n]+)", stderr)
    if not m and not ub:
        return None
    if m:
        kind = f"{m.group(1)}:{m.group(2)}"
        body = stderr[m.end():]
    else:
        kind = "UBSan:" + re.sub(r"[-+]?\d+|'[^']*'", "N", ub.group(2))[:60]
        body = stderr[ub.end():]
    # The first stack after the header is the sink; later sections describe the bad value's origin.
    parts = re.split(r"\n\s*\n", body, maxsplit=1)
    sink = _frames(parts[0])
    rest = parts[1] if len(parts) > 1 else ""
    origin = None
    sv = re.search(r"allocation of '([^']+)' in the stack frame of function '([^']+)'", rest)
    if sv:
        origin = ("stack", sv.group(2), re.sub(r"\d+$", "", sv.group(1)))
    else:
        hk = re.search(r"(heap allocation|heap deallocation|allocated by thread|freed by thread)", rest)
        if hk:
            frames = [f for f, _ in _frames(rest[hk.end():].split("\n\n")[0])]
            origin = ("heap", hk.group(1), tuple(frames[1:4]))   # skip the allocator wrapper itself
    if ub and not m:
        sink = [(sink[0][0] if sink else "?", ub.group(1).split("/")[-1])] + sink[1:]
    return {"kind": kind, "sink": sink[:6], "origin": origin}


def classify(original_stderr: str | None, new_stderr: str) -> dict:
    new = signature(new_stderr)
    orig = signature(original_stderr or "")
    if not orig or not new:
        return {"relation": "unknown", "reason": "original or new diagnostic could not be parsed"}
    evidence = {"original": {"kind": orig["kind"], "sink": orig["sink"][:3], "origin": orig["origin"]},
                "new": {"kind": new["kind"], "sink": new["sink"][:3], "origin": new["origin"]}}
    if orig["kind"] != new["kind"]:
        return {"relation": "unrelated", "reason": "different sanitizer bug kind", **evidence}
    o_top, n_top = (orig["sink"] or [("?", "?")])[0], (new["sink"] or [("?", "?")])[0]
    if o_top == n_top:
        return {"relation": "same_site", "reason": f"same top frame {n_top[0]} at {n_top[1]}", **evidence}
    reasons = []
    if o_top[0] == n_top[0]:
        reasons.append(f"same sink function {n_top[0]}")
    oo, no = orig["origin"], new["origin"]
    if oo and no and oo[0] == no[0] == "stack" and oo[1:] == no[1:]:
        reasons.append(f"same uninitialized variable '{no[2]}' of {no[1]}")
    elif oo and no and oo[0] == no[0] == "stack" and oo[2] == no[2] and len(no[2]) >= 4 \
            and no[2] not in GENERIC_VARS:
        # Copy-pasted sibling: the same local (e.g. geometry_info) left uninitialized in another function.
        reasons.append(f"sibling: same uninitialized variable '{no[2]}' in {no[1]} (original: {oo[1]})")
    if oo and no and oo[0] == no[0] == "heap" and oo[1] == no[1] and set(oo[2]) & set(no[2]):
        reasons.append("bad memory comes from the same allocation path: " + ", ".join(sorted(set(oo[2]) & set(no[2]))))
    shared = {f for f, _ in orig["sink"][:3]} & {f for f, _ in new["sink"][:3]}
    if len(shared) >= 2:
        reasons.append("shared sink chain: " + ", ".join(sorted(shared)))
    if reasons:
        return {"relation": "same_family", "reason": "; ".join(reasons), **evidence}
    return {"relation": "unrelated", "reason": "different sink, origin and call chain", **evidence}


def related(relation: dict) -> bool:
    return relation["relation"] in ("same_site", "same_family", "unknown")


def family_payload(ctx: dict, result: dict, heuristic: dict, rationale: str = "") -> dict:
    """Task for the `family` agent: compare the root cause of a new crash with the original one."""
    return {"round": 0, "case": {k: ctx[k] for k in ("patch", "poc_base64", "targets", "original_crash",
                                                   "patched_source_dir", "clone_candidates") if k in ctx},
            "new_crash": {"candidate": result.get("candidate"), "target": result.get("target"),
                          "sanitizer": result.get("sanitizer"), "rationale": rationale,
                          "stderr": (result.get("execution") or {}).get("stderr", "")[-8000:]},
            "heuristic": heuristic}


def apply_judgement(heuristic: dict, verdict: dict | None, error: str | None = None) -> dict:
    """The agent's root-cause verdict overrides a heuristic 'unrelated'; a failed call keeps the heuristic."""
    if verdict is None:
        return {**heuristic, "judge_error": error} if error else heuristic
    return {**heuristic, "relation": verdict["relation"], "heuristic_relation": heuristic["relation"],
            "reason": f"family agent: {verdict['reason']}", "judge": verdict}
