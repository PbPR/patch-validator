# Patch Validator system overview

Patch Validator tests if a candidate patch still allows a sanitizer-detectable crash from the original defect family. Each run checks one candidate patch. A confirmed finding requires a crash on the **patched** binary, a second run that reproduces it, and a `same_site` or `same_family` match. `not_found_within_budget` means only that the search did not find one.

You can start a run in two ways:
- **ARVO ID mode:** `patch-validator run 9506` finds the image, PoC, fuzzer, and candidate patches under `../patch-research/eval/arvo/9506/`, then builds a `case.json` for each patch attempt.
- **Direct mode:** `patch-validator run path/to/case.json --out path/to/output` uses a prebuilt `case.json` directly.

## System at a glance

![System overview diagram showing the nine model roles, the NLIP search loop, optional container and fuzzing workers, independent verification, and stop conditions](assets/system_overview.svg)

Seven analysis/judging roles, the `container` agent, and the `fuzz_monitor` are NLIP roles. The `builder` agent runs only as a fallback during ARVO preparation. Deterministic software components handle coordination, routing, input execution, and file watching.

## Model agents and responsibilities

| Agent | When it runs | Responsibility |
| --- | --- | --- |
| **Invariant** | First in each round | Derive general safety conditions from the patch and source, with evidence. Its invariant IDs constrain later hypotheses. |
| **Dependency** | Parallel after invariant | Trace input-controlled values to protected operations and find unguarded sibling or cloned paths. Return hypotheses and optional checkpoints. |
| **Specification** | Parallel after invariant | Derive valid input grammar, field rules, and boundary values needed to reach or break an invariant. |
| **Pattern** | Parallel after invariant | Rebuild the original defect chain and apply the configured pattern skill or failure database to find residual paths. |
| **Generator** | After the three analyses | Turn hypotheses into exact input bytes or edits to the original PoC, pick the target fuzzer, and adjust based on feedback. |
| **Debugger** | After failed inputs, when enabled | Rerun selected inputs, inspect the patched source and output, and suggest concrete next inputs. |
| **Family** | Only when a confirmed crash looks `unrelated` | Compare the original and new root causes in source and return `same_family` or `unrelated`. Other agents cannot message this role. |
| **Container** | In parallel with the loop, when enabled | Explore the ARVO image with build, fuzz, and debug tools. Write candidate crash files for the host runner to check. |
| **Fuzz monitor** | Only when background fuzzing finds a crash | Briefly summarize a fuzzer crash artifact and suggest one next test. |
| **Builder** | Only if default `arvo compile` fails | Repair the build environment inside the ARVO container without altering the candidate patch. |

All NLIP roles except `family`, `container`, and `fuzz_monitor` can exchange scoped peer requests or ask the runner to test an input.

With [examples/validator_claude.toml](examples/validator_claude.toml), `invariant`, `dependency`, `family`, and `container` use Claude Opus 5; `specification`, `pattern`, `generator`, `debugger`, and `builder` use Claude Sonnet 5.5; `fuzz_monitor` uses Claude Haiku 5.5.

## One attempt, step by step

1. **Prepare the case.** In ARVO ID mode, the adapter reads each `patch_claude_*/patch.diff`, finds the image and fuzzer, compiles the patched target with `arvo compile`, and writes `case.json`. If the build fails, the `builder` agent may fix it. Direct `case.json` mode skips this step. `--force` archives any old result before rerunning.
2. **Establish baseline evidence.** The runner replays the original PoC on the unpatched binary to capture the original crash. It then copies the source tree, applies the candidate patch, and prepares the patched target.
3. **Run the NLIP search loop.** `invariant` derives safety rules. `dependency`, `specification`, and `pattern` analyze the patched code in parallel and produce linked hypotheses. `generator` builds concrete inputs. The runner executes them and returns sanitizer results and optional GDB checkpoint reachability. `debugger` inspects failed inputs when enabled.
4. **Run parallel workers (optional).** If `[container] enabled = true`, a Claude agent searches inside the ARVO container and writes crashes to `container/inputs/<fuzzer>/`. If `[fuzz] enabled = true`, a model-free AFL++/libFuzzer process ([examples/arvo_fuzz.py](examples/arvo_fuzz.py)) runs alongside the loop. Host watchers collect and test new crash files on the patched binary.
5. **Confirm and classify.** Any sanitizer crash on the patched target is rerun to confirm it reproduces. The relation classifier checks it against the original crash. If the heuristic marks it `unrelated`, the `family` judge decides from source root causes. Confirmed related crashes stop the run; unrelated crashes are saved and sent as feedback to avoid.
6. **Stop and report.** When a related crash is confirmed or the budget runs out, the coordinator stops active model agents and background workers, then writes the final report.

## Communication and execution boundaries

| Path | Transport | Purpose |
| --- | --- | --- |
| Coordinator ↔ role agent | NLIP over local HTTP | Natural-language brief plus `patch-validator/2` JSON payload; one session per role and attempt. |
| Agent → peer or runner | NLIP request/answer | Ask a scoped question or test input bytes. The router enforces sender, target, depth, and budget limits. |
| Container / fuzzer → host runner | Shared directories | Transfer candidate crash files so the host runner verifies them independently. |
| Runner → coordinator | NLIP result | Return execution logs, sanitizer signals, and reachability data. |

When `conversations = true`, resumed agent sessions receive only new updates instead of the full case. `nlip.jsonl` records all messages with run, conversation, and correlation IDs.

## Verdicts, budgets, and artifacts

| Verdict | Meaning |
| --- | --- |
| `sanitizer_failure_confirmed` | A patched-target crash reproduced and matched the original defect family. |
| `unrelated_failure_only` | Only crashes from other, unrelated bugs were confirmed. |
| `not_found_within_budget` | No related crash was found before the budget or round limit ended. This does not prove the patch is complete. |
| `inconclusive` | A build, agent, or transport error prevented a valid result. |

`--total-budget` sets the time limit for an ARVO `run` command across waves of parallel attempts. Each `case.json` enforces its own `time_budget_seconds` and per-turn timeouts, with `rounds` as a secondary cap. There is no global token budget.

For ARVO runs, outputs go to `../patch-research/eval/arvo/<id>/validator/<attempt>/`:
- `report.json`: Verdict, stop reason, evidence, and elapsed time.
- `nlip.jsonl` and `report.nlip`: Message trace and summary.
- `inputs/` and `executions/`: Tested inputs and host run results.
- `container/inputs/` and `background-fuzz/`: Outputs from optional container and fuzzing workers.
- `agent-logs/`: Model transcripts and commands.
- `validator/summary.json`: Combined summary across all patch attempts for that case.

## Main implementation files

- [src/patch_validator/arvo_eval.py](src/patch_validator/arvo_eval.py): ARVO case setup, builds, budgets, and summaries.
- [src/patch_validator/settings.py](src/patch_validator/settings.py): TOML config loading, `project_root` resolution, and backend options.
- [src/patch_validator/workflow.py](src/patch_validator/workflow.py): Coordinator, search rounds, parallel workers, confirmation, and verdict.
- [src/patch_validator/protocol.py](src/patch_validator/protocol.py) and [src/patch_validator/collaboration.py](src/patch_validator/collaboration.py): NLIP bus, router, sessions, and peer requests.
- [src/patch_validator/runner.py](src/patch_validator/runner.py): Patched build, input execution, sanitizer parsing, and GDB probe.
- [src/patch_validator/process.py](src/patch_validator/process.py): Child-process tracking, deadlines, and cancellation.
- [examples/llm_agent.py](examples/llm_agent.py), [src/patch_validator/llm_backends.py](src/patch_validator/llm_backends.py), and [examples/container_agent.py](examples/container_agent.py): Model adapters and container agent.
