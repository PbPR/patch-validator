import base64
import sys
from pathlib import Path

from patch_validator.models import CaseConfig
from patch_validator.runner import Runner


def _config(tmp_path: Path, targets: list[str]) -> CaseConfig:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.c").write_text("x\n")
    (tmp_path / "p.diff").write_text("")
    (tmp_path / "poc").write_bytes(b"x")
    script = "import sys; sys.stderr.write('target=' + sys.argv[1])"
    return CaseConfig(source_dir=str(tmp_path / "src"), patch=str(tmp_path / "p.diff"), poc=str(tmp_path / "poc"),
                      build=["true"], run=[sys.executable, "-c", script, "{target}"], targets=targets)


def _candidate(target: str | None) -> dict:
    return {"candidate": {"name": "c", "data_base64": base64.b64encode(b"data").decode(),
                          "hypothesis_ids": ["h"], "rationale": "r", "target": target}}


def test_runner_substitutes_target_and_rejects_unknown(tmp_path):
    out = tmp_path / "out"
    runner = Runner(_config(tmp_path, ["a_fuzzer", "b_fuzzer"]), tmp_path, out)
    out.mkdir()
    runner.inputs, runner.results = out / "inputs", out / "executions"
    runner.inputs.mkdir()
    runner.results.mkdir()
    runner.repo = tmp_path / "src"
    runner.built = True
    assert "target=b_fuzzer" in runner.run(_candidate("b_fuzzer"))["execution"]["stderr"]
    assert "target=a_fuzzer" in runner.run(_candidate(None))["execution"]["stderr"]      # default = first
    bad = runner.run(_candidate("nope"))
    assert bad["reproduced"] is False and "unknown target" in bad["execution"]["stderr"]


ORIG = """==1==WARNING: MemorySanitizer: use-of-uninitialized-value
    #0 0x1 in LocaleNCompare /src/m/locale.c:1517:10
    #1 0x2 in GetProfilesFromResourceBlock /src/m/profile.c:1482:9
    #2 0x3 in ReadMPCImage /src/m/mpc.c:658:30
    #3 0x4 in LLVMFuzzerTestOneInput /src/m/fuzz.cc:43:11

  Uninitialized value was created by a heap allocation
    #0 0x5 in malloc /src/llvm/projects/compiler-rt/lib/msan/msan_interceptors.cc:944
    #1 0x6 in AcquireQuantumMemory /src/m/memory.c:541:10
    #2 0x7 in BlobToStringInfo /src/m/string.c:233:40
    #3 0x8 in ReadMPCImage /src/m/mpc.c:648:29
"""


def test_relation_same_site_family_unrelated():
    from patch_validator.relation import classify
    miff = ORIG.replace("ReadMPCImage /src/m/mpc.c:658", "ReadMIFFImage /src/m/miff.c:937")
    assert classify(ORIG, miff)["relation"] == "same_site"
    other_sink = miff.replace("LocaleNCompare /src/m/locale.c:1517", "WriteTo8Bim /src/m/profile.c:99")
    assert classify(ORIG, other_sink)["relation"] == "same_family"     # same allocation path
    psd = """WARNING: MemorySanitizer: use-of-uninitialized-value
    #0 0x1 in ParseImageResourceBlocks /src/m/psd.c:833:13
    #1 0x2 in ReadPSDImage /src/m/psd.c:2238:7

  Uninitialized value was created by a heap deallocation
    #0 0x5 in cfree /src/llvm/projects/compiler-rt/x.cc:224
    #1 0x6 in RelinquishMagickMemory /src/m/memory.c:1032:3
    #2 0x7 in DestroyLinkedList /src/m/linked-list.c:234:19
"""
    assert classify(ORIG, psd)["relation"] == "unrelated"
    assert classify(None, psd)["relation"] == "unknown"
