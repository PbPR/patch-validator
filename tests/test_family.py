import json
from pathlib import Path

from patch_validator.relation import apply_judgement, classify, related
from patch_validator.workflow import clone_candidates

STACK = """==1==WARNING: MemorySanitizer: use-of-uninitialized-value
    #0 0x1 in {func} /src/m/coders/{file}:{line}:10
    #1 0x2 in ReadImage /src/m/constitute.c:500:3

  Uninitialized value was created by an allocation of '{var}' in the stack frame of function '{func}'
    #0 0x3 in {func} /src/m/coders/{file}:150
"""


def test_sibling_same_uninitialized_variable_in_other_function():
    miff = STACK.format(func="ReadMIFFImage", file="miff.c", line=900, var="geometry_info")
    mpc = STACK.format(func="ReadMPCImage", file="mpc.c", line=368, var="geometry_info")
    rel = classify(miff, mpc)
    assert rel["relation"] == "same_family" and "sibling" in rel["reason"]
    generic = classify(STACK.format(func="A", file="a.c", line=1, var="buf"),
                       STACK.format(func="B", file="b.c", line=2, var="buf"))
    assert generic["relation"] == "unrelated"          # a generic local name is not evidence of a clone


def test_agent_verdict_overrides_heuristic_unrelated():
    heuristic = {"relation": "unrelated", "reason": "different sink, origin and call chain"}
    verdict = {"relation": "same_family", "original_root_cause": "x", "new_root_cause": "y",
               "sibling": True, "reason": "copied parser", "evidence": [{"source": "a.c:1", "detail": "d"}]}
    rel = apply_judgement(heuristic, verdict)
    assert related(rel) and rel["heuristic_relation"] == "unrelated" and rel["judge"]["sibling"]
    failed = apply_judgement(heuristic, None, "timeout")
    assert not related(failed) and failed["judge_error"] == "timeout"


def test_clone_candidates_finds_unpatched_copy(tmp_path):
    body = ["    flags=ParseGeometry(value,&geometry_info);",
            "    image->chromaticity.red_primary.x=geometry_info.rho;",
            "    image->chromaticity.red_primary.y=geometry_info.sigma;",
            "    if ((flags & SigmaValue) == 0) image->x=image->y;"]
    for name in ("miff.c", "mpc.c", "other.c"):
        lines = body if name != "other.c" else ["int main(void) { return 0; }"]
        (tmp_path / name).write_text("\n".join(["void f(void) {"] + lines + ["}"]) + "\n")
    patch = "diff --git a/miff.c b/miff.c\n--- a/miff.c\n+++ b/miff.c\n@@ -1,6 +1,7 @@\n void f(void) {\n" \
            + "+    SetGeometryInfo(&geometry_info);\n" + "".join(f" {l}\n" for l in body) + " }\n"
    found = clone_candidates(tmp_path, patch)
    assert [c["file"] for c in found] == ["mpc.c"] and found[0]["shared_lines"] == 4


def test_relabel_report_uses_judge_only_for_unrelated(tmp_path):
    from patch_validator.arvo_eval import relabel_report
    miff = STACK.format(func="ReadMIFFImage", file="miff.c", line=900, var="geometry_info")
    other = STACK.format(func="GetPathComponent", file="utility.c", line=1322, var="message")
    report = {"verdict": "unrelated_failure_only", "original_crash": {"sanitizer": "MSan", "stderr": miff},
              "rounds": [{"executions": [
                  {"candidate": "same", "sha256": "a", "confirmed": True, "execution": {"stderr": miff}},
                  {"candidate": "other", "sha256": "b", "confirmed": True, "execution": {"stderr": other}}]}]}
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))
    calls = []

    def judge(e, heuristic, rnd):
        calls.append(e["candidate"])
        return apply_judgement(heuristic, {"relation": "same_family", "reason": "sibling", "judge": 1} | {
            "original_root_cause": "o", "new_root_cause": "n", "sibling": True, "evidence": []})
    out = relabel_report(path, judge)
    assert calls == ["other"] and out["verdict"] == "sanitizer_failure_confirmed"
    assert out["confirmed_inputs"] == ["a", "b"] and out["verdict_before_relabel"] == "unrelated_failure_only"
    relabel_report(path, judge)                       # cached verdict is reused, not asked again
    assert calls == ["other"]
