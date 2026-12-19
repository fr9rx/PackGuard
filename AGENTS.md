# AGENTS.md

Context for AI coding assistants working in PackGuard, in particular on **Stage 2 v8**. The human
guide with the full steps is [`docs/stage2-v8-handoff.md`](docs/stage2-v8-handoff.md); the
maintainer's own rules are in [`CLAUDE.md`](CLAUDE.md) and apply to you too.

## What the project is

PackGuard flags malicious npm packages in two stages.

| Part | Where | Language |
|---|---|---|
| Stage 1 scanner: NCD of package chunks against known malware | `src/`, `Makefile` | C |
| CLI and TUI: runs Stage 1, then Stage 2 | `frontend/` | Rust |
| Stage 2 model: fine-tuned code model, 8-bit ONNX, one folder per version | `stage 2 LLM Model/v1` to `v7.3` | Python |
| Stage 1 experiments | `experiments/v1` to `v11` | Python, shell |
| Results and design notes | `docs/` | Markdown |
| Specs for tasks | `specs/` | Markdown |
| Dataset locations and filtering | `dataset_index.md` | Markdown |

The current Stage 2 is **v7.3** (`stage 2 LLM Model/v7.3/`): Nano-Scout, then Beast-Verifier,
then Titan-Judge, shipped threshold 0.50. Entry points:

- `record_builder.package_dir_to_record(path)`: reads one package folder into a record of chunks;
- `stage2_filter.PackGuardStage2Model(model_dir, threshold=None, threads=N)`, with
  `predict_record_detailed(record)` returning `prob`, `flagged`, `tier_used`, `raw_max_prob`,
  `num_windows`, `window_probs`;
- `stage2_filter.py --self-test` (31 probes), `stage2_scan_folder.py --packages DIR --out-dir DIR`.

## The v8 task

Build a Stage 2 v8 and measure it on the same test sets as v3 to v7.3, so it compares with
[`docs/STAGE2_V7_3_RESULTS.md`](docs/STAGE2_V7_3_RESULTS.md). Done means a
`docs/STAGE2_V8_RESULTS.md` in that file's format, with v8 next to v3, v6, v7, v7.1, v7.2 and v7.3.

## Where the files are (on the tester's machine)

The test sets come as an encrypted zip (password `infected`) from the maintainer; see the handoff
guide. After unzipping in `~/pg-data`:

| Path | What |
|---|---|
| `~/pg-data/pg-test-sets/known/` | 11,050 malicious packages, one `name@version` folder each |
| `~/pg-data/pg-test-sets/new/` | 9,085 malicious packages |
| `~/pg-data/pg-test-sets/benign/` | 2,549 benign packages |
| `~/pg-data/pg-test-sets/manifests/manifest_{real,invented}.json` | category of every package |
| `~/pg-data/pg-test-sets/diag73/flaw_check_v73.py` | the harness that made the v7.3 report |
| `~/pg-data/pg-test-sets/diag73/rows.jsonl`, `report.json` | v7.3 per-package results and report |
| `~/pg-data/pg-test-sets/{stage2,diag5,diag6,diag7,diag71,diag72}/` | earlier versions' results, read by the report phase |
| `~/pg-data/pg-scan/rule-test/` | four probe packages |
| `~/pg-v73/v7.3/` | a copy of the v7.3 folder with `model_int8/` installed |
| `~/pg-venv/` | CPU scoring venv: `onnxruntime`, `tokenizers`, `numpy` |

`flaw_check_v73.py` hard-codes the maintainer's server paths (`/root/pg-v73/v7.3`,
`/root/pg-test-sets/...`, `/root/pg-scan/rule-test`). Override them with its flags
(`--sets-dir`, `--manifest-dir`, `--out-dir`, `--probe-dir`, `--v3-dir`, `--v6-dir`, `--v7-dir`,
`--v71-dir`, `--v72-dir`, `--v5-sample`, `--model-dir`) and edit the `V73_DIR` and `DIAG6`
constants, which are used for imports.

## How to run the tests

```bash
~/pg-venv/bin/python ~/pg-v73/v7.3/stage2_filter.py --self-test
~/pg-venv/bin/python -I experiments/stage2-v8/flaw_check_v8.py score probes hooks transforms report \
    --out-dir ~/pg-out/v8 --threads 3 --limit 20
```

`flaw_check_v8.py` is a copy of `flaw_check_v73.py` that loads v8 and adds a v7.3 column from
`diag73/rows.jsonl`. Drop `--limit` for the full run, which takes many hours: run it with `nohup`
or in `tmux`. `score` resumes from `rows.jsonl` if stopped. Keep scoring on CPU with 3 threads so
latencies compare with the v7.x tables.

Other tests in the repository: `cd frontend && cargo test` (Rust CLI), `make` (Stage 1 build).

## Rules

- **Never add, change or remove files under `stage 2 LLM Model/`.** Put v8 code in
  `experiments/stage2-v8/` and write docs in `docs/`. Read v7.3 from its folder or from a copy;
  installers that write next to themselves run from a copy.
- **Live malware.** `known/` and `new/` are real npm malware. Work with them only on Linux, WSL or
  a VM. Never run `npm`, `node`, `npx` or any install script on a sample. Read them as bytes only.
- **Never commit extracted samples, model weights or the test-set zip.** Only encrypted zips under
  100 MB belong in `data/`, and `data/` is stored byte for byte.
- **Don't fit to the test sets.** They are for comparison, not training, tuning or picking a
  threshold: every version since v3 was measured on them. Report numbers at v8's shipped threshold.
- **Count stubs the same way.** 1,200 harmless stubs (`known/encoded_loader`,
  `new/eval_decode`, `new/hex_loader`) are reported with and without; flagging one is a false
  alarm on harmless code.
- **Comments in code** follow `CLAUDE.md`: only a purpose comment above a function (any length) or
  a struct (one line); none inside function bodies, no trailing or file-header comments.
- **Test inputs** for a function go in `tests/<function_name>_test/` and are kept after the run.
- **Commits and PRs** use the committer's own git identity and do not credit an AI assistant.
