"""Verify paper tables from the submitted artifact checkout."""

import filecmp
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


def verify_artifacts(root: Path) -> None:
    review_script = root / "safeose_pattern_review/scripts/verify_paper_numbers.py"
    validator = root / "safeose_patch_validator"
    table_script = validator / "scripts/verify_table2.py"
    tables = ("attempts.tsv", "case_outcomes.tsv")
    for path in (review_script, table_script, *(validator / name for name in tables)):
        if not path.is_file():
            raise FileNotFoundError(f"Missing artifact file: {path}")

    summaries = sorted(validator.glob("cases/*/summary.json"))
    if not summaries:
        raise FileNotFoundError(f"No case summaries found under {validator / 'cases'}")

    subprocess.run([sys.executable, "-I", str(review_script)], check=True)
    # The Table 2 script writes beside its inputs. Give it a temporary copy
    # of the summaries so the submitted TSVs remain available for comparison.
    with TemporaryDirectory(prefix="patch-validator-") as directory:
        work = Path(directory)
        script = work / table_script.relative_to(validator)
        script.parent.mkdir()
        shutil.copyfile(table_script, script)
        for summary in summaries:
            dest = work / summary.relative_to(validator)
            dest.parent.mkdir(parents=True)
            shutil.copyfile(summary, dest)
        subprocess.run([sys.executable, "-I", str(script)], check=True)
        for name in tables:
            if not filecmp.cmp(work / name, validator / name, shallow=False):
                raise ValueError(f"Recomputed table differs from {validator / name}")
    print("Table 2 TSVs match the submitted files.")
