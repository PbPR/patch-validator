"""Deterministic fixture backend: demonstrates communication, not LLM reasoning."""
import base64
import json
import sys

request = json.load(sys.stdin)
role = request["role"]
task = request["task"]
if role == "invariant":
    result = {"summary": "The copy requires a checked input length before it runs.",
              "invariants": [{"id": "copy-bounds", "condition": "Copy length is within the input buffer",
                              "protected_operation": "parser copy", "scope": "parser.c",
                              "assumptions": [], "evidence": [{"source": "weak.patch",
                              "detail": "The patch adds a guard before the copy."}]}], "requests": []}
elif role == "generator":
    value = b"A!123456" if task["round"] == 1 else b"B!123456"
    result = {"summary": "Try a record type after incorporating execution feedback.",
              "candidates": [{"name": f"type-{chr(value[0])}",
                              "data_base64": base64.b64encode(value).decode(),
                              "hypothesis_ids": ["specification:alternate-type"],
                              "rationale": "The specification permits arbitrary type bytes."}],
              "requests": []}
else:
    entries = {
        "dependency": ("copy-reachability", "The copy is reached when the second byte is '!'.", "parser.c:12", "source: parser.c"),
        "specification": ("alternate-type", "A different type byte can reach the same copy.", "parser.c:12", "SPEC.md"),
        "pattern": ("narrow-guard", "The patch guards only type A.", "parser.c:12", "weak.patch"),
    }
    name, description, target, source = entries[role]
    result = {"summary": description,
              "hypotheses": [{"id": name, "description": description, "target": target,
                              "constraints": ["second byte is !", "length >= 8"],
                              "invariant_ids": ["copy-bounds"] if task.get("invariants") else [],
                              "evidence": [{"source": source, "detail": description}],
                              "sanitizer": "ASan"}], "requests": []}
print(json.dumps(result))
