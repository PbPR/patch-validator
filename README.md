# Patch Validator

See [SYSTEM_OVERVIEW.md](SYSTEM_OVERVIEW.md) for the system design, execution flow, and verdict rules.

Patch Validator searches for sanitizer-detectable bugs that a C/C++ candidate patch leaves behind.

In the staged workflow:
1. The **invariant** agent derives safety conditions from the patch diff and source code.
2. Three static analysis agents (**dependency**, **specification**, and **pattern**) test those conditions and propose hypotheses.
3. The **generator** turns those hypotheses into concrete input bytes.
4. The **runner** builds the patched program with ASan/UBSan and runs each input.
5. Each round sends execution results back to the analysis agents.
6. An optional **debugger** agent can rerun inputs and inspect the patched target directly.

## Verify the submission artifacts

Clone the two submission repositories into the same parent directory.

```sh
git clone https://github.com/PbPR/patch-artifact.git
git clone https://github.com/PbPR/patch-validator.git
cd patch-validator
uv sync
uv run patch-validator verify-artifacts
```

The command reads Table 1 data from `safeose_pattern_review/` and recomputes Table 2 from the saved case summaries in `safeose_patch_validator/`. It compares the regenerated `attempts.tsv` and `case_outcomes.tsv` with the submitted files and exits with an error if either differs. The check runs without Docker or model credentials and leaves the artifact checkout unchanged. Use `--artifact-root /path/to/patch-artifact` for a different checkout location.

## Install and run the fixture test

From the `patch-validator` checkout:

```sh
uv sync --extra test
uv run patch-validator run examples/case.json --out runs/demo
uv run pytest
```

The fixture in [examples/case.json](examples/case.json) runs a simple target with a weak patch:
- First, it tests record type `A`, which the patch blocks.
- Next, it uses execution feedback to test record type `B`, which triggers an ASan report.
- `runs/demo/nlip.jsonl` records all NLIP messages.
- `runs/demo/report.json` stores the verdict and evidence.

This fixture uses a rule-based demo agent ([examples/demo_agent.py](examples/demo_agent.py)). It tests the message loop and runner, not LLM quality.

## Connect real agent backends

Each agent command reads one JSON object from `stdin`. That JSON contains `role`, `instruction`, `task`, and `output_schema`. The command must write one JSON object matching `output_schema` to `stdout`.

You can connect any model service or local model:
- Set `agents.<role>.command` in `case.json`.
- Or start an HTTP service with `patch-validator serve ROLE --command PROGRAM ARG... --port PORT`, and set `endpoints.<role>` to its `/nlip` URL. Endpoints take priority over in-process commands.

Staged configurations use `invariant`, `dependency`, `specification`, `pattern`, and `generator`. The `debugger` role is optional. Configurations without `invariant` use the legacy parallel-analysis flow.

Key rules in the staged flow:
- The `invariant` response must list `id`, `condition`, `protected_operation`, `scope`, `assumptions`, and `evidence`.
- Static hypotheses must cite valid invariant IDs. Unlinked hypotheses are dropped before input generation.
- The `pattern` agent receives `failure_db` or `pattern_skill_dir` when set. If neither is set, it cannot claim a database-backed pattern match.
- Timed runs use `time_budget_seconds` as the main wall-clock limit and `rounds` as a secondary cap. `progress.json` updates after each round, and a generator error only skips that round.
- When `probe_binary` is set, the runner validates checkpoint lines in source and runs GDB ([examples/gdb_reach.py](examples/gdb_reach.py)) to report which checkpoints an input reached. The original PoC sets the baseline route.
- To run with local Ollama, set `OLLAMA_MODEL` and use `["python", "examples/ollama_agent.py"]` as each role command. This requires a running Ollama server and an installed model.

The validator uses local HTTP with NLIP message structures (`nlip_sdk`). Full ECMA-431/434 transport and security-profile conformance has not been checked.

## ARVO eval cases by ID

With the two checkouts as siblings, `uv run patch-validator run 3560` reads `patch-artifact/safeose_pattern_review/01_dataset/candidate_patches/3560_patch_claude_*/patch.diff`. It builds and validates the candidate against the ARVO Docker image. New reports are written under `patch-validator/runs/eval-arvo/results/3560/validator/`.

The run requires Docker and access to the configured agent backend. `verify-artifacts` checks the saved submission results separately. For an original evaluation workspace containing `<id>/patch_claude_*/patch.diff`, pass its directory with `--eval-root`. Those runs write results under `<id>/validator/`. Exported source, PoCs, and built fuzzers are cached in `runs/eval-arvo/`.

Useful options:
- `--total-budget`: Total seconds for the run, including builds (default: `5400`, split across waves of `--jobs` attempts).
- `--budget`: Fixed seconds per attempt instead of `--total-budget`.
- `--jobs`: Parallel attempts (default: `3`).
- `--force`: Archive old results and rerun attempts that already have a report.
- `--attempt`: Run one `patch_claude_*` directory under a single ARVO case ID.
- `--eval-root`: Custom path to the ARVO eval directory.
- `--config`: Path to a TOML config file (or set `PATCH_VALIDATOR_CONFIG`).
- `--no-builder`: Do not start the builder agent when `arvo compile` fails.

If `arvo compile` fails, the **builder** agent ([examples/codex_builder.py](examples/codex_builder.py)) tries to repair the build inside a running container. Its output is accepted only if the candidate patch is still applied intact (`patch -p1 -R --dry-run`) and `/out/<fuzzer>` was rebuilt with a new SHA-256 hash. Builder logs go to `runs/eval-arvo/<id>/<attempt>/builder/` and `validator/<attempt>/builder.json`.

### NLIP collaboration (`[nlip]`)

Every message uses `patch-validator/2` inside an NLIP envelope ([src/patch_validator/protocol.py](src/patch_validator/protocol.py)):
- The main text is a natural-language instruction.
- A JSON submessage carries the structured payload.
- The conversation token is `<run>/<role>` for coordinator turns, or `<run>/<a>-><b>` for peer requests.
- `nlip.jsonl` logs all messages, and `report.nlip` holds summary counts.

Collaboration features:
- **Natural-language briefs:** The coordinator writes each turn's instruction from the current run state (`collaboration.brief`). Agents see it as `coordinator_message`.
- **Conversations:** Each role keeps one session across the run (Codex `thread/resume` or Claude `--session-id`/`--resume`). Later turns send only new feedback, hypotheses, and peer answers. If resume fails, the full context is sent in a new session.
- **Structured requests:** Agents can return `requests` items such as `{"to": "specification", "ask": "..."}` or `{"to": "runner", "ask": "...", "input_hex": "...", "target": "..."}`. Peer roles return `PeerAnswer`. The runner tests the bytes and counts them as a `source: requests` round. Plain-string requests become open questions for all roles in the next round.
- **Live requests:** Agents with shell access to `127.0.0.1` can call `python examples/pv_ask.py <role|runner> "<question>" [--input-file F --target T]` mid-turn. The coordinator's `Router` checks the run ID, sender, allowed target, depth limit (`1`), and `live_request_budget`. Read-only Codex sandboxes usually block local sockets, and the container agent does not use `pv_ask.py`.

### Agent backends (`validator.toml`)

[validator.toml](validator.toml) (or `--config` / `$PATCH_VALIDATOR_CONFIG`) sets the backend and model for each role:
- `project_root`: Parent directory containing `patch-validator` and `patch-research`. Leave `""` to use the parent of `patch-validator`.
- `[agents]`: Sets default `backend` (`"codex"` or `"claude"`) and `timeout`.
- `[roles.<role>]`: Overrides backend, model, effort, or timeout for a specific role (`invariant`, `dependency`, `specification`, `pattern`, `generator`, `debugger`, `family`, `fuzz_monitor`).
- `[builder]`: Overrides settings for the build-repair agent.
- `[codex]` and `[claude]`: Sets model, effort, `cyber`, `home` (`CODEX_HOME`, `""` = `~/.codex`), `bin`, `config_dir` (`CLAUDE_CONFIG_DIR`), and `extra_args`.
- `[run]`: Sets default `total_budget`, `jobs`, `builder`, and `debugger_in_arvo`.

Both backends run through [examples/llm_agent.py](examples/llm_agent.py) and [src/patch_validator/llm_backends.py](src/patch_validator/llm_backends.py). Read-only roles run in restricted mode (Codex `read-only` sandbox; Claude Code `dontAsk` with a read-only allowlist and web tools disabled). `debugger` and `builder` run with full shell permissions (`danger-full-access` / `--dangerously-skip-permissions`). Logs go to `validator/<attempt>/agent-logs/<role>-*/`. See [examples/validator_claude.toml](examples/validator_claude.toml) and [examples/validator_codex.toml](examples/validator_codex.toml) for ready-to-use examples.

### Container agent (`[container]`)

Setting `[container] enabled = true` starts a background Claude Code session inside the case's Docker image ([examples/container_agent.py](examples/container_agent.py)):
- The candidate patch is applied in `/src/<project>`, `/out` holds patched fuzzers, and `/out.orig` holds the unpatched fuzzers.
- Git history is removed with `remove-git-access.sh`, and web tools are disabled.
- The agent can read code, rebuild (`arvo compile`), fuzz, and debug. It writes crash inputs to `/agent-out/inputs/<fuzzer>/` (`validator/<attempt>/container/inputs/` on the host).
- A host watcher runs every new file on the patched binary, checks its defect family, and stops active agents if a related crash is confirmed.
- By default (`egress = "allowlist"`), the container uses an internal Docker network (`arvo-choice-internal`) and an allow-list proxy sidecar from `patch-research` that permits only the model API hosts from `env_file`. Connection attempts are saved to `container/EGRESS.jsonl`. Setting `egress = "open"` uses the plain Docker `network` instead.

### Multiple targets and error handling

ARVO images often include many fuzz targets. The build step keeps every rebuilt libFuzzer binary in `runs/eval-arvo/<id>/<attempt>/fuzzers/` and lists them in `case.json` under `targets` (default crashing target first). The generator can set `target` per candidate input to test sibling parsers.

A single failed agent call only skips that round. Three failed rounds in a row stop the run with verdict `inconclusive`.

### Defect-family classification

A crash on the patched binary only counts if it comes from the same defect family as the original PoC:
1. **Heuristic ([src/patch_validator/relation.py](src/patch_validator/relation.py)):** Compares sanitizer diagnostics and marks crashes as `same_site`, `same_family` (including matching uninitialized local variables in copy-pasted sibling functions), or `unrelated`.
2. **Family judge:** If the heuristic returns `unrelated`, the `family` agent reads the patched source tree and compares the bad-state producers for both crashes. Its verdict overrides the heuristic. Other agents cannot send peer requests to `family`.
3. **Sibling discovery:** `case.clone_candidates` lists unpatched files that repeat lines from the patched hunks so `dependency` and `pattern` can check unfixed copies across the tree.

Unrelated crashes are saved in `unrelated_confirmed_inputs` and sent back to the agents so they avoid those paths. If only unrelated crashes are found, the verdict is `unrelated_failure_only`. You can recompute relations on existing reports without rerunning by using `patch-validator relabel <ids>`.

## Manual `case.json` format

For non-ARVO targets, pass a `case.json` file with `--out`:
- `source_dir`: Path to the vulnerable source tree.
- `patch`: Unified diff relative to `source_dir`.
- `poc`: Original PoC input file.
- `source_files` and `specification_files`: Paths inside `source_dir` shown to agents.
- `failure_db` / `pattern_skill_dir`: Optional pattern references.
- `build` and `run`: Command arrays. `run` can use `{input}`, `{workspace}`, and `{target}`. The runner copies `source_dir` into the output folder, applies `patch`, and sets default ASan/UBSan flags. Keep `--out` outside `source_dir`.

Generated inputs are capped at 1 MiB. A crash must reproduce twice on the patched target to be confirmed. A `not_found_within_budget` verdict means no related crash was found in time; it does not prove the patch is complete. Run untrusted targets inside containers.
