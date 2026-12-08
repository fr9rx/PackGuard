# v10: Stage 1 false-alarm triage

Why does Stage 1 known mode flag benign packages? Step 6 of the
[improvement plan](../../docs/stage1-improvement-plan.md) (the learning curve in
`experiments/v8/` and `experiments/v9/`) showed recall flat at 98.0% from 100% of the
references up, while 69 of 600 held-out benign packages were flagged at 100% (11.5%)
and 92 of 600 at 125% (15.3%). This experiment gives every one of those flags a cause,
to choose the next plan step and for the write-up. It changes no detection code and
runs no new scan. The spec is [`specs/stage1-fa-triage.md`](../../specs/stage1-fa-triage.md).

## Data

The existing step 6 reports on the VPS, from
`packguard --mode known -B <benign refs> <malware refs> <test>` (seed 20261114):

| Run | Reports | References | Benign flagged |
|---|---|---|---|
| 100% | `~/pg-curve/seed20261114/p100/reports/benign/` | 8,440 malware folders, 1,949 benign packages (on disk) | 69/600 |
| 125% | `~/pg-curve/seed20261114/p125/reports/benign/` | 10,047 malware folders, 2,436 benign packages (deleted with the v9 additions) | 92/600 |

The 600 benign test packages are in `~/pg-curve/test/benign/`. "Flagged" is the
package-level `"flagged": true`, as `experiments/v9/scripts/summarize_curve.py`
counts it. Together the two runs flag **98** packages: 63 in both, 6 only at 100%
and 29 only at 125%.

## Method

1. `scripts/triage.py` reads both runs' reports, exits with an error unless it finds
   69/600 and 92/600, collects the chunks that set each package's flag (raw chunks
   that are flagged and not ignored, and flagged normalised chunks), records their
   signals (length, view, NCD, benign NCD, matched reference, minified or not,
   config-file name, whether the reference exists in the 100% set) and proposes a cause.
2. `scripts/normview` (C, built from `scripts/normview.c` and `src/normalise.c`)
   prints a normalised chunk exactly as known mode scores it, so normalised
   matches can be read. `scripts/show.py` prints each package's flagging chunks, the
   benign text and, for the 100% run, the matched malware text: a raw match from
   the offset the report gives, a normalised match from the start of the matched
   file (reports carry no offset for normalised matches). Malware text was read on
   the server only.
3. All 98 packages were read by hand. The decisions are in
   [`results/hand_causes.csv`](results/hand_causes.csv): 32 of the 98 script
   proposals were changed.
4. `scripts/label_check.py` looked every package up on the npm registry, the npm
   downloads API and OSV, to catch a benign label that may be wrong.
5. `scripts/build_tables.py` merges the signals, the hand causes and the label check
   into the tables below, and exits with an error unless the counts reproduce 69 and
   92 and the causes add up to both.

### Causes

| # | Cause | Meaning |
|---|---|---|
| 1 | Shared template or generated boilerplate | Both sides carry the same template, config or generated file: create-next-app config, istanbul coverage report, TypeScript or Babel emit helpers, ESLint config, framework scaffold |
| 2 | Accidental match | Unrelated code of 256 bytes or more at a moderate distance |
| 3 | Short chunk | Every flagging chunk is under 256 bytes and only a generic token shape matches |
| 4 | Minified or bundler-generated code | webpack, Rollup or UMD runtime and minified output |
| 5 | Benign label may be wrong | The benign package itself looks malicious |
| 6 | New reference added at 125% | Flagged only at 125%, and every flagging match is a reference added at 125% |
| 7 | Library code copied into a malware reference | The matched malware reference is a clone, typosquat or bundle that contains a real library's code (new category: the data showed it) |

One main cause per package. When several chunks flag a package, the flagging chunk
of 256 bytes or more with the lowest NCD decides it, and the others are noted as
"Also" in the per-package table; when every flagging chunk is under 256 bytes the
cause is 3, unless both sides are the same template (1). Because the main cause
follows one deciding chunk, the count of a cause is an upper bound on what a fix for
that cause alone can remove. A package flagged in both runs is decided once, on its
100% chunks, and counted with that cause in the 125% column too.

## Results

| # | Cause | 100% refs | % of 69 | 125% refs | % of 92 |
|---|---|---:|---:|---:|---:|
| 1 | Shared template or generated boilerplate | 8 | 11.6% | 6 | 6.5% |
| 2 | Accidental match | 9 | 13.0% | 7 | 7.6% |
| 3 | Short chunk (under 256 B) | 36 | 52.2% | 34 | 37.0% |
| 4 | Minified or bundler-generated code | 4 | 5.8% | 4 | 4.3% |
| 5 | Benign label may be wrong | 0 | 0.0% | 0 | 0.0% |
| 6 | New reference added at 125% | 0 | 0.0% | 29 | 31.5% |
| 7 | Library code copied into a malware reference | 12 | 17.4% | 12 | 13.0% |
| | **Total** | **69** (11.5% of 600) | | **92** (15.3% of 600) | |

Full tables: [`results/cause_counts.md`](results/cause_counts.md),
[`results/per_package.md`](results/per_package.md) and
[`results/per_package.csv`](results/per_package.csv).

### 1. Short normalised chunks: 36 of 69 (52%)

The 256-byte floor in `src/main.c` (`min_js_bytes`, applied in `write_package()`)
only covers raw JavaScript chunks, including decoded payloads in the raw view.
Normalised-view chunks, including the normalised copies of decoded payloads, have no
floor, and content-defined chunking on the normalised view produces many tiny ones.
36 of the 69 packages are flagged **only** by normalised chunks of 6 to 236 bytes, 13
of them at NCD 0.00 and the rest up to 0.56, on generic token shapes that thousands of
files share, for example:

- `module .exports ={I :S }` (24 B): nwb's project-template configs;
- `S require (S )` (14 B): one-line require stubs in ncjsm (and as extra chunks in unenv and makula-schedule);
- `I I I` (6 B): a decoded test vector in brave-crypto.

The benign veto does not catch them because the benign references rarely hold the
exact same tiny shape (benign NCD 0.17 to 1.0). At 125%, 45 of 92 are flagged only by
such chunks.

### 2. Library code inside malware references: 12 of 69 (17%)

Many malicious npm packages are a full copy of a real library plus a small payload.
Their reference chunks are mostly the library's own code, so the real library
matches them:

| Benign package | Malware reference |
|---|---|
| express@5.3.0 | `express-js-web@5.2.4`, `epxresso@5.1.3` |
| eth-block-tracker@8.1.0 | `ethblk-tracker@8.1.0` |
| escope@4.0.0 | `eslint-scope-util@7.3.2` |
| eslint@10.14.0 | `stylelint-recommended@13.10.9` |
| minimist-options@4.1.0 | `@0xengine_meow@1.2.7` (bundles minimist-options) |
| fetch@1.1.0 | `nodemailer-helper@1.0.6` |
| @playwright/mcp@0.0.84 | `@ejazullah_browser-mcp@0.0.59` |
| react-html-attributes@1.4.6 | `express-dompurify@3.1.4` |
| @remix-run/router@1.23.4 | `@brewnet_cli@0.0.10` (an admin UI bundle that contains react-router's history code) |
| @ardatan/sync-fetch, cryptocurrency-address-validator, cool-countdown-timer | bundles of the `buffer` polyfill, js-sha3 and React's JSX runtime |

ajv@8.20.0 also matches an ajv clone (`arjvg@6.12.18`) in three of its four chunks,
but its deciding chunk is an accidental match. Most of these packages are popular
(express and eslint each have over 850 million downloads a month, ajv over 2 billion),
so in use these false alarms would be frequent.

### 3. Templates and generated files: 8 of 69 (12%)

Both sides ship the same generated or template file: istanbul's
`coverage/lcov-report` scripts (three benign packages, one malware reference), the
create-next-app `next.config.mjs`, TypeScript `__exportStar` helpers, Babel class
helpers, an ESLint flat-config template and an n8n node scaffold. The 125% run shows
that benign references fix this cause: two of these packages (the ESLint config and the
n8n node) were no longer flagged at 125% because a new benign reference held the same
kind of file.

### 4. Accidental matches (9) and minified or bundled code (4)

The accidental matches sit at NCD 0.40 to 0.64 on unrelated code: a CLI launcher, a
string-hash helper, test files, a long list of constants. The minified ones match
on webpack, Rollup and UMD runtime code.

### 5. Benign labels: none look wrong

No package has an OSV `MAL-` advisory or an npm security holding version, and every
version is still published. The four that looked odd were checked:

- `0x0lobersyko` is a create-next-app scaffold published to npm (two config files).
- `your-installer-package` is a component-cloning CLI that runs git.
- `process-browserify` is a browser `process` polyfill with a file-system worker.
- `domain-glossary-phone`'s postinstall only installs husky hooks.

### 6. What the 125% references added

All 29 packages flagged only at 125% matched references added from the other
providers (NPMAnalysis, malicious-package-dataset, DataDog extras). Six packages
flagged at 100% were no longer flagged at 125%. In each, the malware NCD stayed the same
and a new benign reference came closer than the malware NCD plus the margin (read from
the reports on the server):

| Package | Malware NCD | Benign NCD at 100% | Benign NCD at 125% | New closest benign reference |
|---|---:|---:|---:|---|
| @kafkajs/confluent-schema-registry@4.1.0 | 0.477 | 0.555 | 0.508 | code-replacer@0.1.4 |
| jwalker@3.0.93 | 0.495 | 0.703 | 0.514 | eslint-plugin-import-helpers@2.0.2 `eslint.config.mjs` |
| n8n-nodes-yaml@0.2.0 (raw) | 0.673 | 0.808 | 0.641 | n8n-nodes-carbonejs@1.3.0 (another n8n node) |
| path-unified@0.2.0 | 0.542 | 0.627 | 0.585 | @graasp/apps-query-client@4.1.0 |
| gatsby-i18n@1.1.8 | 0.527 | 0.606 | 0.576 | khroma@2.1.0 |
| mimetext@3.0.28 | 0.474 | 0.579 | 0.433 | @fisker/prettier-config@6.0.1 |

Judged from the benign side only, the 29 new ones look like:

- short chunks: 11;
- templates or generated files: 8 (an ESLint config, a Gruntfile, Babel helpers, JSDoc template scripts);
- accidental matches: 6;
- library clones: 3 (a SheetJS clone holding `ssf`, a sass-loader look-alike, `anis-regex`);
- bundler output: 1.

So the new sources added references that match short files, templates and copied
library code, which is why false alarms rose while recall did not.

## Recommendation

Next step: **plan section 5, short-chunk handling.** Apply the 256-byte floor (or a
length-dependent threshold) to normalised-view chunks, including normalised payloads,
as it already applies to raw chunks.

- It is the largest cause by far: it could remove **at most 36 of the 69** false
  alarms (11.5% → 5.5%), and 45 of 92 at 125%.
- The change is one condition in the normalised loop of `write_package()`.
- Before adopting it, measure the recall cost: count how many detected malware
  packages in the existing p100 malware reports are flagged only by normalised
  chunks under 256 bytes.

After that: **clean the malware references of copied library code**, by diffing each
clone against the library it copies. This is the plan's section 3 idea applied to the
references, and the same tooling the `compromised_lib` samples need. It could remove
at most 12 more. Together, at most 48 of 69, leaving at least 21 (3.5%).

These are upper bounds from the causes, not re-scored results.

## Limits

- Counts are upper bounds per cause; no fix was re-scored and the recall cost of
  each fix is not measured.
- One seed and 600 benign packages: the 95% interval on 11.5% is 9.2% to 14.3%.
- The 29 packages flagged only at 125% were judged from the benign side only.
- A multi-chunk package's cause follows one deciding chunk; other chunks are noted.
  A package flagged in both runs keeps its 100% cause in the 125% column, although
  its 125% flagging chunks can differ (for example makula-schedule is flagged at 125%
  only by a 14-byte chunk).
- Normalised malware matches were read from the start of the matched file, since the
  reports give no offset for them; for large references the matched region itself was
  not seen, and those decisions rest on the benign side, the NCD and the file name.
- One reader made the hand decisions; they were not checked by a second person.
- The benign test packages come from the v7 corpus (npm-high-impact and long-tail
  search results, at most 128 KiB of JavaScript per package), not all package sizes.

## Reproduce

On the VPS, with the step 6 reports in place:

```bash
mkdir -p ~/pg-fa-triage/scripts ~/pg-fa-triage/src ~/pg-fa-triage/bin
cp experiments/v10/scripts/*.py experiments/v10/scripts/normview.c ~/pg-fa-triage/scripts/
cp src/normalise.c src/normalise.h ~/pg-fa-triage/src/
cd ~/pg-fa-triage
cc -std=c11 -O2 -Wall -Wextra -Isrc -o bin/normview scripts/normview.c src/normalise.c
python3 -I scripts/triage.py
python3 -I scripts/label_check.py
python3 -I scripts/show.py --cause 3
```

`triage.py` writes `out/triage_detail.json` (with benign chunk text, kept on the
server) and `out/triage_signals.csv`. Copy `triage_signals.csv` and
`label_check.json` into `experiments/v10/results/`, then on any machine:

```bash
python3 -I experiments/v10/scripts/build_tables.py
```
