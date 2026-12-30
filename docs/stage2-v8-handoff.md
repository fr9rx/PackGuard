# Stage 2 v8: test-set handoff

This page is for someone who builds and tests a **Stage 2 v8** model on the same test sets as the
v3 to v7.3 Stage 2 tests, so the results line up with
[`STAGE2_V7_3_RESULTS.md`](STAGE2_V7_3_RESULTS.md) without a new dataset. If you work with an AI
coding assistant, point it at [`../AGENTS.md`](../AGENTS.md) as well.

> **v8 is built.** The app ships v8.2 (`stage 2 LLM Model/v8/`), and its results are in
> `stage 2 LLM Model/STAGE2_V8_TO_V8_2_EVOLUTION.md`. This page stays as the guide to the test sets and
> to measuring another version on them: where it says v8 below, read the version you test.

> **Malware safety.** `known/` and `new/` are live npm malware. Unzip and work with them only on
> Linux, inside WSL or in a VM. Never run `npm`, `node`, `npx` or Windows Script Host on a sample,
> and never commit extracted files. Keep the zip encrypted when you move it.

## 1. What PackGuard is, in one minute

PackGuard flags malicious npm packages in two stages:

- **Stage 1** (C scanner in `src/`, Windows app in `frontend/`) compares every chunk of a package
  against known malware by normalised compression distance (NCD). It is fast and catches copies
  and variants.
- **Stage 2** (Python, `stage 2 LLM Model/`) is a fine-tuned code model exported to 8-bit ONNX.
  In the pipeline it rechecks what Stage 1 flagged; in these tests it scores **every package on its
  own**, with no Stage 1 gate.

The baseline of these tests is **v7.3** (`stage 2 LLM Model/v7.3/`): a three-tier cascade
(Nano-Scout, then Beast-Verifier, then the 398M Titan-Judge) with a shipped threshold of 0.50. v8 is
compared against it.

## 2. Download the test sets

| | |
|---|---|
| URL | `https://pgdata.fr9rx.org/pg-test-sets.zip` |
| Login | HTTP basic auth; the maintainer sends you the user name and password privately |
| Size | 95,712,256 bytes (91 MiB) |
| SHA-256 | `4a0eaaca8892c0b14fc9b36b0945deba8c97d70764c29ced84ed03f51ea726c5` |
| Zip password | `infected` |

The link is only switched on while you download (section 8); ask the maintainer first. Then, on
your Linux machine:

```bash
mkdir -p ~/pg-data && cd ~/pg-data
curl -fL -u '<user>' -o pg-test-sets.zip https://pgdata.fr9rx.org/pg-test-sets.zip
sha256sum pg-test-sets.zip
unzip -q -P infected pg-test-sets.zip
```

`curl -u '<user>'` with no `:password` asks for the password, so it does not end up in your shell
history. Check the unzip:

```bash
for s in known new benign; do echo "$s $(find ~/pg-data/pg-test-sets/$s -mindepth 1 -maxdepth 1 -type d | wc -l)"; done
# known 11050
# new 9085
# benign 2549
```

## 3. What is in the zip

```
pg-test-sets/
├── known/              11,050 malicious packages (real + generated variants of known families)
├── new/                 9,085 malicious packages (campaigns unlike the references)
├── benign/              2,549 benign npm packages
├── manifests/          manifest_real.json, manifest_invented.json: set, kind, category, package, version, group
├── stage2/<set>/results.csv     v3 per-package results (comparison column)
├── diag5/diag5.jsonl            the v5 stratified sample (1,350 malicious, 500 benign)
├── diag6/common.py, rows.jsonl  v6 helpers and per-package results
├── diag7/rows.jsonl             v7 per-package results
├── diag71/rows.jsonl            v7.1 per-package results
├── diag72/rows.jsonl            v7.2 per-package results
├── diag73/                      the v7.3 test: harness, scripts, per-package rows and report.json
└── run_stage2_all.sh            the original v3 runner (historical; its paths are the server's)
pg-scan/rule-test/               four probe packages scored by every version since v3
```

Each package is one folder named `name@version` (scoped names use `@scope__name@version` or
`@scope@name@version`), in normal npm layout with a `package.json` and the JavaScript files.
Nested paths are flattened with `__`.

Things to know before you read any number:

- **Stub fixtures.** 1,200 packages in the malware sets are harmless stubs:
  `known/encoded_loader` (600), `new/eval_decode` (300) and `new/hex_loader` (300). The v7.x reports
  show recall with and without them, and count flagging one as a false alarm on harmless code.
  Categories come from the manifests.
- **Not a held-out set.** Every Stage 2 version since v3 has been measured on these sets, and v7
  patches were made after looking at them ([`STAGE2_V7_FLAWS.md`](STAGE2_V7_FLAWS.md)). Use them to
  **compare** v8 with earlier versions. Do not train on them, tune on them or pick a threshold from
  them, or the comparison stops meaning anything.
- The benign set has no install scripts; the hooks test adds them.

## 4. Set up the machine

You need Linux (a GPU or cloud box is fine), Python 3.10+ with `venv`, git, and about 3 GB of free
disk for the extracted sets and the models.

```bash
git clone https://github.com/fr9rx/PackGuard.git
cd PackGuard
```

**Scoring** is CPU-only ONNX, like every v7.x test. **Training** needs a GPU and PyTorch; the v7.x
training pipeline and its flags are in `stage 2 LLM Model/v7.3/README.md` and
`train_v7_1_pipeline.py`. If you train on the GPU box, keep scoring on CPU with a fixed thread count
so latencies compare with the v7.x tables (they used 3 ONNX threads on a 3-vCPU server).

## 5. Install the v7.3 baseline

The installer writes `model_int8/` next to itself, and no files may be added to
`stage 2 LLM Model/`, so install it from a copy:

```bash
mkdir -p ~/pg-v73
cp -r "stage 2 LLM Model/v7.3" ~/pg-v73/v7.3
bash ~/pg-v73/v7.3/install_model.sh
```

The v7.3 installer only downloads the model into `~/pg-v73/v7.3/model_int8/`; it does not make a
Python environment. Make one for scoring (the server used `onnxruntime` 1.31.1, `tokenizers`
0.23.3, `numpy` 2.5.4):

```bash
python3 -m venv ~/pg-venv
~/pg-venv/bin/pip install onnxruntime==1.31.1 tokenizers==0.23.3 numpy==2.5.4
```

Check the archive against the SHA-256 values in `stage 2 LLM Model/v7.3/MODEL_DOWNLOAD.md`, then
run the self-test, which must pass 31/31:

```bash
~/pg-venv/bin/python ~/pg-v73/v7.3/stage2_filter.py --self-test
```

You do **not** need to rescore v7.3: its per-package rows are in `pg-test-sets/diag73/rows.jsonl`
(10 hours of scoring on the server).

## 6. Put v8 in its own folder

Work in `experiments/stage2-v8/` (or your own repository). Never add, change or remove files under
`stage 2 LLM Model/`; read v7.3 from there or from your copy.

For the comparison to hold, v8 should read packages the way v7.3 does, with
`record_builder.package_dir_to_record(<package dir>)`, and expose a scorer that returns, per
package, at least the probability, the verdict and the tier that decided it (v7.3's
`PackGuardStage2Model.predict_record_detailed()` returns `prob`, `flagged`, `tier_used`,
`raw_max_prob`, `num_windows` and `window_probs`).

## 7. Run the tests

### Quick check on a few packages

v7.3's folder scanner scores a folder of packages and writes results:

```bash
~/pg-venv/bin/python ~/pg-v73/v7.3/stage2_scan_folder.py \
    --packages ~/pg-data/pg-test-sets/benign --out-dir ~/pg-out/v73-benign --threads 3
```

Use the same call shape for v8 once it has an equivalent script.

### The full test (same report as v7.x)

The v7.3 report was made by `pg-test-sets/diag73/flaw_check_v73.py`, with these phases:

| Phase | What it does |
|---|---|
| `score` | scores every package in `known`, `new` and `benign`, appends to `<out-dir>/rows.jsonl`, resumes if stopped |
| `probes` | scores the four `rule-test` probes and runs the model's self-test |
| `hooks` | adds benign install hooks to benign packages and rescores them |
| `transforms` | rescores benign and malware packages after renaming, padding, `_0x` names and other transforms |
| `report` | builds `report.json`: recall per set and category, with and without stubs, benign flag rate, AUC, thresholds 0.30 to 0.945, latency, and comparison columns for v3 to v7.2 |

To test v8, copy it to `experiments/stage2-v8/flaw_check_v8.py` and change:

1. `V73_DIR` to your v8 model folder, so `import stage2_filter` and `from record_builder import ...`
   load v8 (or replace those imports with v8's equivalents);
2. `DIAG6` and every `/root/pg-test-sets/...` default to `~/pg-data/pg-test-sets/...`, and
   `--probe-dir` to `~/pg-data/pg-scan/rule-test`;
3. the `report` phase, to add v7.3 as a comparison column from `diag73/rows.jsonl`, the same way it
   reads `diag71` and `diag72`; and
4. `TIERS`, if v8's tier names differ.

Then run it on CPU, in the background, since a full run takes many hours:

```bash
mkdir -p ~/pg-out/v8 && cd ~/pg-out/v8
nohup ~/pg-venv/bin/python -I ~/PackGuard/experiments/stage2-v8/flaw_check_v8.py \
    score probes hooks transforms report --out-dir ~/pg-out/v8 --threads 3 \
    > run_main.log 2>&1 &
```

Use `--limit N` for a dry run on a few packages per set first.

### What "tested" means

Write `docs/STAGE2_V8_RESULTS.md` in the format of [`STAGE2_V7_3_RESULTS.md`](STAGE2_V7_3_RESULTS.md):
what was run (install, self-test, scoring, harness, run time), then the results table with v8 at
its shipped threshold next to v3, v6, v7, v7.1, v7.2 and v7.3:

- `known`, `new` and all-malicious recall, with and without the 1,200 stubs;
- stub fixtures flagged; benign flagged out of 2,549;
- AUC; median latency per package and on benign;
- the v5-sample table, the hooks and transform tables, and how each README claim reproduces.

## 8. For the maintainer: switching the link on and off

Everything lives on the server; the login is in `/root/pg-share/CREDENTIALS` (mode 600) and is never
in git.

```bash
# on
ln -sf /etc/nginx/sites-available/pgdata /etc/nginx/sites-enabled/pgdata && nginx -t && systemctl reload nginx
# off
rm -f /etc/nginx/sites-enabled/pgdata && nginx -t && systemctl reload nginx
```

When the link is off, the URL returns 502. Other files:

| Path | What |
|---|---|
| `/var/www/pgdata/pg-test-sets.zip` | the served copy |
| `/root/pg-share/pg-test-sets.zip` | the original |
| `/etc/nginx/sites-available/pgdata` | site on `127.0.0.1:8091`, basic auth, serves only the zip |
| `/etc/nginx/pgdata.htpasswd` | the hashed login |
| `/etc/cloudflared/config.yml` | `pgdata.fr9rx.org` rule; backup in `config.yml.bak-<time>` |

To change the password:
`printf 'pgfriend:%s\n' "$(openssl passwd -apr1 '<new password>')" > /etc/nginx/pgdata.htpasswd`.
To remove the link for good, delete the site, the htpasswd file and the `pgdata.fr9rx.org` rule,
restart `cloudflared`, and delete the `pgdata` CNAME in Cloudflare DNS.
