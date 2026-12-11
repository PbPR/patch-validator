"""Rule-based pilot agents. They test plumbing on real cases, not model quality."""
import base64
import json
import sys

request = json.load(sys.stdin)
role, task = request["role"], request["task"]
case = task["case"]
if role != "generator":
    details = {
        "dependency": ("The patch changes a source path; mutate the PoC to seek alternate data paths.", "patch.diff"),
        "specification": ("Preserve the PoC container format while perturbing selected bytes.", "original PoC"),
        "pattern": ("The candidate patch may cover only part of the input domain.", "patch.diff"),
    }
    description, source = details[role]
    result = {"summary": description, "hypotheses": [{
        "id": "poc-neighbor", "description": description,
        "target": "patch-modified code", "constraints": ["mutate original PoC bytes"],
        "evidence": [{"source": source, "detail": description}],
        "sanitizer": "either"}], "requests": []}
else:
    data = bytearray(base64.b64decode(case["poc_base64"]))
    previous = {f["sha256"] for f in task["sanitizer_feedback"]}
    candidates = []
    ids = [h["id"] for h in task["hypotheses"]]
    if data:
        positions = sorted({0, 1, 2, 3, 4, len(data)//4, len(data)//2,
                            3*len(data)//4, len(data)-2, len(data)-1})
        for i in positions:
            if not 0 <= i < len(data):
                continue
            for delta in (1, 0x80):
                variant = data.copy()
                variant[i] ^= delta
                import hashlib
                digest = hashlib.sha256(variant).hexdigest()
                if digest in previous:
                    continue
                candidates.append({"name": f"byte-{i}-xor-{delta}",
                    "data_base64": base64.b64encode(variant).decode(),
                    "hypothesis_ids": ids[:1], "rationale": "PoC neighbor for alternate path"})
    result = {"summary": "Generated neighboring PoC byte variants using prior feedback.",
              "candidates": candidates[:task["max_candidates"]], "requests": []}
print(json.dumps(result))
