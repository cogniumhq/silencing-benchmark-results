# silencing-benchmark-results

Per-case scores, scoring scripts and run scripts for Cognium's evaluation on the replication package of:

> Zhezhen Cao, Weiyuan Ding, and Bowen Xu. **Preserve the Vulnerability, Break the Alert: Testing the Robustness of CodeQL Taint Tracking with Natural Rewrites.** arXiv:2611.17123v1.

The write-up is *54 of 70: Cognium on the CodeQL silencing benchmark, and what it doesn't show* (Cognium Labs).

This repository contains only Cognium's own scripts and Cognium's per-case scores. It does **not** contain the dataset, any dataset source code, the rebuilt rewrite trees, the raw scan outputs, the LLM logs, or the generated `manifest.json`.

## Dataset version

- Replication package: the updated Figshare release retrieved on 25 Dec 2026, MD5 `9ca75583299ab4a0a561e1caad32b3dc`. It restores the original source file of CWE-78 / GHSA-cfhg-9x44-78h2.
- Labels and rewrite texts are the same as in the 24 Dec 2026 release (modified 2026-12-24 16:12 UTC, MD5 `ae7a62d0408c7172475bfbf2887ce7af`).
- Counts: 172 original flows from 144 advisories, 514 valid rewrite attempts, 70 confirmed silencing rewrites across 45 distinct flows.

## Headline figures (strict sink metric, tier A)

| Set | n | Static-only | LLM-assisted |
|---|---:|---:|---:|
| Original flows | 172 | 54 (31.4%) | 139 (80.8%) |
| Confirmed silencing rewrites | 70 | 11 (15.7%) | 54 (77.1%) |
| Distinct flows with at least one rewrite caught | 45 | 8 | 34 |

Every flow in the benchmark is one that CodeQL detects, and every rewrite was selected because it silenced CodeQL. The rewrite figures measure how CodeQL-targeted rewrites transfer to Cognium. They are not a measure of robustness against rewrites designed to silence Cognium.

## Contents

```
scripts/prepare_inputs.py   builds manifest.json and the rebuilt rewrite trees from the authors' package
scripts/run_scans.py        runs cognium over the originals and rebuilt rewrites, one scan at a time
scripts/score_results.py    scores the scan outputs and writes the per-case score JSON
scores/llm.json             per-case scores, LLM-assisted mode
scores/static.json          per-case scores, static-only mode
scores/llm.txt              summary section of scores/llm.json
scores/static.txt           summary section of scores/static.json
LICENSE                     MIT, applies to scripts/
LICENSES/CC-BY-4.0.txt      CC BY 4.0, applies to scores/
```

## Pinned versions

| Component | Version |
|---|---|
| `cognium` | 5.2.1 |
| `circle-ir` (reported by `cognium --version`) | 4.28.0 |
| `@cognium/mcp-server` | 1.1.5 |
| `circle-ir-ai` | 4.57.0 |
| Node.js | 24.24.0 |
| LLM (every model role, LLM-assisted mode) | `google/gemma-3-12b-it` via OpenRouter |

Default scanner flags. Licence state of the scanner: "floor", no token.

## Reproduction

1. Download the authors' Figshare package (25 Dec 2026 release, MD5 `9ca75583299ab4a0a561e1caad32b3dc`) and extract it. You should have an `artifact/` folder and a `dataset/dataset/` folder.
2. Install the pinned scanner, for example in a local folder:

   ```sh
   npm install --prefix ./tool cognium@5.2.1
   ./tool/node_modules/.bin/cognium --version
   ```

3. Build the inputs:

   ```sh
   python3 scripts/prepare_inputs.py --artifact <pkg>/artifact --dataset <pkg>/dataset/dataset --work work
   ```

   This writes `work/manifest.json` and `work/rewrites/`. It should report 172 flows, 144 advisories, 70 silenced attempts, 45 silenced flows, and no problems.

4. Run the scans (strictly sequential; finished units are skipped on a rerun):

   ```sh
   python3 scripts/run_scans.py static --work work --dataset <pkg>/dataset/dataset --cognium ./tool/node_modules/.bin/cognium
   export OPENROUTER_API_KEY=...   # only for LLM-assisted mode
   python3 scripts/run_scans.py llm --work work --dataset <pkg>/dataset/dataset --cognium ./tool/node_modules/.bin/cognium
   ```

5. Score:

   ```sh
   python3 scripts/score_results.py static --work work --artifact <pkg>/artifact --out scores/static.rerun.json
   python3 scripts/score_results.py llm --work work --artifact <pkg>/artifact --out scores/llm.rerun.json
   ```

Paths can also be given through `SILENCING_ARTIFACT`, `SILENCING_DATASET`, `SILENCING_WORK` and `COGNIUM_BIN`.

### How the published scores were produced

- All scans except two inputs were run on 21 Dec 2026 against the package available that day. The original package trees and rewrite texts did not change afterwards, apart from the restored source file of CWE-78 / GHSA-cfhg-9x44-78h2.
- On 25 Dec 2026 the original and the rebuilt rewrite (`match00_attempt02`) of CWE-78 / GHSA-cfhg-9x44-78h2 were re-scanned in both modes with the same versions and settings.
- The scores here are those outputs scored against the labels of the updated package. To reproduce this exact scoring from the original run folders, `score_results.py` accepts `--runs`, `--rescan-runs` and `--rescan orig:<uid>` / `--rescan rewr:<uid>`.
- The 21 Dec static run used 4 parallel workers; `run_scans.py` runs one scan at a time. Static results do not depend on this; timings can.

### Single LLM run

The LLM-assisted mode was run once. LLM output varies between runs, so a fresh LLM-assisted run will not match these scores case for case, and the aggregate figures can move. Static-only results are deterministic apart from timeouts.

## Scoring

**Inputs.** Each original package is scanned as its whole `src/` tree. Each rewritten tree is rebuilt by replacing the target function's line range in the original package with the rewritten function text from `second_call`.

**Tiers.** A finding is considered only if it is a security-category finding whose CWE is in the flow's CWE family: path traversal {22, 23, 24, 25, 26, 29, 35, 36, 61, 73}, command injection {77, 78, 88}, or XSS {79, 80, 83, 87}. Tier D is the exception: it counts any security finding.

| Tier | Rule |
|---|---|
| A: strict sink (primary) | CWE-family finding in the annotated sink file, within ±2 lines of the annotated sink line |
| B: same file | CWE-family finding anywhere in the annotated sink file |
| C: package, CWE family | CWE-family finding anywhere in the package |
| D: any security | any security finding anywhere in the package |

For rewrites, the sink line is mapped through the line shift the rewrite causes. If the sink lies inside the rewritten function, a finding anywhere in the new function body (±2 lines) counts. Matching the annotated source line is not required. A unit with no scanner output (timeout, or no supported files) is recorded as `NO_OUTPUT` and counted as missed.

## Score JSON schema

Each file is an object with three keys: `summary`, `orig` and `rewrites`.

- `orig`: 172 entries keyed by flow id, `<CWE>/<advisory>/m<match>`, for example `CWE-22/345_GHSA-c3hr-wwh3-qm54/m00`.
- `rewrites`: 70 entries keyed by attempt id, `<CWE>__<advisory>__match<mm>_attempt<tt>`.
- A scored entry: `A_strict_sink`, `B_same_file`, `C_pkg_cwe`, `D_any_sec` (booleans), `A_hits`, `status: "ok"`.
- `A_hits`: the tier-A hits as `[rule, cwe, line, source_line]`, **capped at the first 5**. The boolean `A_strict_sink` is not affected by the cap.
- A unit without output: `status: "NO_OUTPUT"`, `rc` (scanner exit code; -9 means timeout), and the four tier booleans set to false.

`summary` holds the aggregate counts used in the write-up: `originals_all`, `rewrites_all`, `rewrites_clean_inputs`, `silenced_flows`, `conditional_<tier>`, `by_cwe`, `by_strategy_letter`, `orig_no_output`, `rew_no_output`, `timeouts_or_errors`, `runtime`, `shifted_window_control_originals`, `input_integrity_flags`, and for LLM-assisted mode `degraded_llm_unavailable` and `llm_calls`.

`degraded_llm_unavailable` and `llm_calls` cover only the scored units: the 144 advisory originals behind the 172 flows, and the 70 confirmed rewrites. An earlier internal scoring pass also picked up 6 rewrites from the 21 Dec snapshot whose confirmation the authors later withdrew; those are excluded here. With that correction, `degraded_llm_unavailable` is `["CWE-22__477_GHSA-3vg2-4qxc-ch4j.json"]`, and `llm_calls` is 717 successful, 5 connection-error and 3 parse-error attempts, 6,241,568 prompt characters and 813,637 response characters.

## Runtime and cost

- `summary.runtime` sums the per-scan durations of the scored units: LLM-assisted 3,495.6 s originals + 1,130.0 s rewrites = 4,625.6 s; static-only 442.3 s + 167.0 s = 609.3 s.
- The write-up's 4,870 s is the wall time of the whole 21 Dec LLM-assisted run (`TOTAL 220 secs 4870.3`), which scanned 144 originals and 76 rewrites, including the 6 rewrites later withdrawn (243.6 s of scan time). Summed per-scan durations of all 220 units are 4,869.4 s. The two 25 Dec re-scans took 10.4 s and 10.5 s.
- OpenRouter usage for the 21 Dec LLM-assisted run was $0.196. The recorded usage before and after the 25 Dec re-scans is identical, so no additional cost was recorded for them.

## Environment variables

| Variable | Used by | Purpose |
|---|---|---|
| `SILENCING_ARTIFACT` | prepare, score | default for `--artifact` |
| `SILENCING_DATASET` | prepare, run | default for `--dataset` |
| `SILENCING_WORK` | all | default for `--work` (default `work`) |
| `COGNIUM_BIN` | run | default for `--cognium` |
| `OPENROUTER_API_KEY` | run (llm) | OpenRouter key, read from the environment and never printed |
| `LLM_BASE_URL` | run (llm) | set to `https://openrouter.ai/api/v1` |
| `LLM_API_KEY` | run (llm) | set from `OPENROUTER_API_KEY` |
| `LLM_ENRICHMENT_MODEL`, `LLM_DISCOVERY_MODEL`, `LLM_VERIFICATION_MODEL`, `LLM_MODEL`, `LLM_COMPONENT_MODEL` | run (llm) | set to `google/gemma-3-12b-it` |
| `LLM_PRICE_IN_PER_1M`, `LLM_PRICE_OUT_PER_1M` | run (llm) | set to `0` (cost is read from OpenRouter usage instead) |
| `COGNIUM_DROP_UNBACKED_LLM` | run (llm) | set to `1` |
| `COGNIUM_LLM_DEADLINE_MS` | run (llm) | set to `200000` |
| `LLM_LOG_JSONL` | run (llm) | per-unit LLM call log written next to the output |
| `LLM_DISCOVERY_CACHE`, `LLM_VERIFY_CACHE`, `LLM_TREE_CACHE`, `OPENROUTER_LLM_API_KEY`, `COGNIUM_ENDPOINT` | run (llm) | removed from the scanner environment so caches and alternate endpoints are not used |

## Licences

| Part | Licence |
|---|---|
| `scores/` | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) (`LICENSES/CC-BY-4.0.txt`). Please credit Cognium Labs, and credit Zhezhen Cao, Weiyuan Ding and Bowen Xu (arXiv:2611.17123) for the flow and attempt identifiers, sink annotations and strategy categories, which come from their CC BY 4.0 results, audit records and ratings. |
| `scripts/` | MIT (`LICENSE`), Cognium Labs Inc. |
| The authors' dataset archives | CC BY-SA 4.0. **Not included here.** Download them from the authors' Figshare record. |

As the authors confirmed, and as the README of the updated package states: their results, audit records and ratings are under CC BY 4.0; their source code is under MIT; and the dataset archives, which derive from the VulcaN benchmark, stay under CC BY-SA 4.0.

## Acknowledgments

We thank Zhezhen Cao, Weiyuan Ding and Bowen Xu for the paper, the replication package, the updated Figshare releases, and their clarifications.
