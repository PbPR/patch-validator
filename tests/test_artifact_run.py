from pathlib import Path

from patch_validator import arvo_eval


def test_artifact_candidate_is_discovered_without_writing_to_checkout(tmp_path, monkeypatch):
    patches = tmp_path / "patch-artifact" / "safeose_pattern_review" / "01_dataset" / "candidate_patches"
    candidate = patches / "3560_patch_claude_20260904-085716"
    candidate.mkdir(parents=True)
    (candidate / "patch.diff").write_text("candidate patch")
    monkeypatch.setattr(arvo_eval, "WORK_ROOT", tmp_path / "validator-runs")

    case = arvo_eval.ArvoCase("3560", patches)

    assert case.attempts == [candidate]
    assert case.eval_dir == tmp_path / "validator-runs" / "results" / "3560"
    assert list(patches.iterdir()) == [candidate]


def test_original_eval_layout_still_works(tmp_path, monkeypatch):
    candidate = tmp_path / "arvo" / "3560" / "patch_claude_20260904-085716"
    candidate.mkdir(parents=True)
    (candidate / "patch.diff").write_text("candidate patch")
    monkeypatch.setattr(arvo_eval, "WORK_ROOT", tmp_path / "validator-runs")

    case = arvo_eval.ArvoCase("3560", tmp_path / "arvo")

    assert case.attempts == [candidate]
    assert case.eval_dir == candidate.parent
