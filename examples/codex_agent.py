"""Backward-compatible entry point (old case.json files): the Codex backend of llm_agent.py."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from llm_agent import main  # noqa: E402

if __name__ == "__main__":
    if "--backend" not in sys.argv:
        sys.argv[1:1] = ["--backend", "codex"]
    main()
