# Stage 1 improvement plan

Ideas for improving the compression scanner over about three months, collected on 2026-11-12. Nothing here is implemented or measured yet. Paper titles and years are from memory: check each one before citing it.

## Where Stage 1 stands

- Known mode (v6) on the T1–T4 benchmark: 94–98% recall at 2.2% benign flagged. There is little room left on this benchmark, and more tuning on it risks fitting the benchmark.
- The room is outside it. Known gaps:
  - `mal_newver`: 125/200 (62.5%) in the validation sample. New versions often move the attack into an install script with a new endpoint.
  - Obfuscated benign code: known mode flags 162 of 200 benign packages rewritten by `javascript-obfuscator`, and 161 of them match only malware references that hold that tool's output. 713 malware reference packages do, and no benign one ([`experiments/v13/`](../experiments/v13/README.md)). With `--clean only` (v14, off by default) it is 10 of 200 other packages instead of 151, but still 41 of 100 after the tool's high preset.
  - The false-alarm figure rests on a small benign set. On 600 held-out benign packages of up to 128 KiB (section 6), known mode flags 11.5%; the causes are in [`stage1-false-alarms.md`](stage1-false-alarms.md).
  - The six test sets overlap with the malware references: 1,184 of 1,846 malware packages share a package name or a whole file (64 bytes or more) with them, 168 of them the name, because the leak check missed that `@scope__name` and `@scope_name` are the same. v12 catches 97.6% of all, and 94.1% (623 of 662; 92.0–95.7%) of those that share nothing. Found 2026-12-23. `known_mal_newname` holds republished copies on purpose.
  - The 20,135-package test sets were only sampled (10–20 per category).
  - New mode's primitive channel is keyword matching, so ordinary code that uses `child_process` plus network can trigger it.
  - A family that is not in the references is invisible to known mode by design.

## 1. Measure first (finished)

Without these, it is not possible to tell where the ceiling is.

- Scan the full `known` and `new` test sets, all categories.
- Build a held-out benign set of several thousand packages, never used as a reference or for tuning.
- Split by time: references from before a date, test packages from after it.
- Test real tools: `javascript-obfuscator`, `terser`, and bundled output from webpack or esbuild.
- Check for leakage: no test package name or code shape may appear in the references.
- False-alarm triage (done 2026-12-08): causes of the 69/600 and 92/600 benign false alarms from section 6 in [`stage1-false-alarms.md`](stage1-false-alarms.md) and [`experiments/v10/`](../experiments/v10/README.md).

Real tools (done 2026-12-23, [`experiments/v13/`](../experiments/v13/README.md)): of 200 known malware packages, 195 are still caught after `terser`, 197 after `esbuild --minify`, 169 after `javascript-obfuscator` and 108 after its high preset. The last two mostly recognise the tool, not the malware: the same tool on benign packages gives 162 and 114 of 200 flagged. Repeated on 2026-12-24 with other packages and `--clean only` ([`experiments/v14/`](../experiments/v14/README.md)): after the default 196 of 200 malware packages are caught, 174 of them by their own original, and 10 of 200 benign ones are flagged; after the high preset 61 of 100 and 41 of 100.

Still open from this list: bundled output, where many modules end up in one file (webpack, `esbuild --bundle`), is untested.

Papers:
- Pendlebury et al., "TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time" (USENIX Security 2019)
- Arp et al., "Dos and Don'ts of Machine Learning in Computer Security" (USENIX Security 2022)

## 2. One mode for known and new packages

The scanner cannot know in advance whether a package belongs to a known family, so the user should not have to choose a mode.

- Compute every signal in one pass per chunk: raw NCD, normalised NCD, benign NCD, behavioural primitives.
- Decide in tiers:
  - **known**: the v6 rule as it is (0.70 raw, 0.65 normalised, 0.50 install scripts, with the benign margins);
  - **new**: not a known hit, but raw NCD at or below 0.50 or the primitive rule fires;
  - **clean**: neither.
- Apply the benign veto to the new channel too. New mode has no `-B` today, and combining the modes adds their false alarms.
- Write the tier into the report, for example `"verdict": "known" | "new" | "clean"`. A known hit can stand alone; a new hit is what Stage 2 should review.
- Test: scan the `known` set, the `new` set and the held-out benign set with the combined mode and compare with each single mode. Recall becomes the union of both modes; so do false alarms unless the veto holds them down.

## 3. Compare with the previous version

Probably the largest gain. It targets `mal_newver` and the `compromised_lib` samples that are still to collect.

- Score what changed between a package and its previous release, not the whole package.
- A small malicious addition to a large benign library is diluted in the whole package and stands out in the diff.

Papers:
- Garrett et al., "Detecting Suspicious Package Updates" (ICSE-NIER 2019)
- Vu et al., "LastPyMile: Identifying the Discrepancy between Sources and Packages" (ESEC/FSE 2021)
- Scalco et al., "On the Feasibility of Detecting Injections in Malicious npm Packages" (ARES 2022)

## 4. A better view of the code

The normalised view is lexical (identifiers to `I`, strings to `S`, numbers to `N`). Stronger obfuscation changes structure, not only names.

- Add a de-obfuscation pre-pass: string-array unpacking, hidden operators and calls put back, constant folding of strings. This extends the base64 and hex decoding already in place. The AST view of v13 gains nothing on obfuscated code without it. Plan, confirmed by the owner on 2026-12-23: [`specs/stage1-deobfuscator.md`](../specs/stage1-deobfuscator.md). Of the 8,440 malware references, 707 hold `javascript-obfuscator` output: 634 with a rotated string table, 307 with operators or calls hidden in a lookup object, 50 with shuffled blocks (`experiments/v14/scripts/count_tricks.py`).
  - Done 2026-12-24, off by default (`--clean off|only|both`): 99.5% of the strings of obfuscated benign code come back and 609 of the 634 malware packages with a rotated table are solved. On the test sets `only` catches 1,799 instead of 1,802 of 1,846 and flags the same 33 of 600 benign packages. Of 200 benign packages rewritten by the tool it flags 10 instead of 151 ([`experiments/v14/`](../experiments/v14/README.md)).
  - Open: the high preset. The tool's code against debuggers and console output stays, and so does its self-defending code when fake branches are mixed in; 41 of 100 benign packages match one malware reference that carries the same code. Next step for the cleaner: these blocks and the fake branches.
  - Open: with `only`, an obfuscated file that cannot be cleaned no longer matches its cleaned copies in the references. `both` should avoid that and is not measured. Cleaning the references once and storing them would save the 26 s that loading takes longer.
- Put obfuscated copies of benign packages into the benign references, so that the benign check can cancel the code `javascript-obfuscator` itself adds. Suggested by v13, not tried; queued last (see "Queue").
- Score slices around sensitive calls: only the code that flows into `child_process`, network or file APIs.

### Layered view pipeline

Work like an interpreter: each layer strips more of what an attacker can change for free (names, layout, literal values, how a construct is written) and keeps what the attack needs to work.

```
file → normalise → tokens → AST → grammar rules → count models → one score in bits
```

Every step only transforms; only the last one decides.

- **Trade-off.** Deeper layers are harder to fool by rewriting (invariance) but make more programs look alike, benign ones included (discrimination). Example: `module .exports ={I :S }` already matches malware after token normalisation. Keep the raw and token views; add the deeper layers next to them, not in their place.
- **AST layer.** Parse with tree-sitter or an own parser, serialise the node types in a fixed order, and compare with xz as the token view does today. Plan: [`specs/stage1-ast-view.md`](../specs/stage1-ast-view.md).
  - Done 2026-12-23 with an own parser, off by default (`-a`): no gain on the test sets (97.6% recall, benign flagged 33 → 35 of 600), 2 more of 200 malware packages caught after `terser` and after `esbuild`, none after `javascript-obfuscator`, about a quarter more scan time ([`experiments/v13/`](../experiments/v13/README.md)). The next layers can build on its tree.
- **Grammar layer.** Run Re-Pair or BPE on the serialised AST: the most frequent pair of symbols repeatedly becomes a new rule, so repeated code becomes named building blocks. The rules are the vocabulary for the next layer. A rule matches wherever the code sits in the file, so moved or split code still matches. Rules shared with a reference explain a hit; they do not vote on it.
  - Done 2026-12-25, off by default (`--grammar`, [`experiments/v18/`](../experiments/v18/README.md)): a gain is **not proven**. At equal false alarms the count model catches 37 with rules and 16 with tokens of the 278 deciding malware packages, but the 95% interval of the difference reaches from −8 to +39. Under the limits a scan would have it is 39 against 13, both with 13 of 1,949 harmless packages flagged in addition. On the test sets nothing is gained (1,821 of 1,846; benign flagged 36 instead of 34 of 600). It stays in the scanner and the app as a switch, and names the code shapes that weighed most.
- **Count-model layer.** One context model of malware and one of benign code (PPM or CTW, counts in hashed tables, no learned weights), read over the rule sequence. Score = bits under the benign model − bits under the malware model, per token: positive looks like malware. The per-position difference is a surprise map that shows where in a file the code looks malicious, which counters dilution and tells Stage 2 where to look. Scan cost does not grow with the number of references, and a new sample is added by adding its counts.
  - Trial done 2026-12-24, without the grammar layer ([`experiments/v15/`](../experiments/v15/README.md)): the models catch 219 of the 498 malware packages that Stage 1 missed in v13's calibrate run and flag 13 more of 1,949 benign ones, which passes the rule fixed in advance. 189 of the 219 come from a model of install scripts. The scanner's own install-script rule, which only `--mode new` uses, catches 173 of the same packages and flags 1.4% of benign scripts instead of 0.6%. The JavaScript model catches 31, of which 18 are `javascript-obfuscator` output, and would not have passed alone.
  - The JavaScript model is in the scanner and the app since 2026-12-25 by the owner's decision, on by default in known mode (`--count-model`, [`experiments/v17/`](../experiments/v17/README.md)). No gain on the test sets (1,821 of 1,846 before and after, benign flagged 33 → 34 of 600). It flags all 200 of 200 packages rewritten by `javascript-obfuscator`, malware and harmless alike. The model of install scripts is dropped, also by the owner.
  - The model of install scripts came back on 2026-12-26 with the owner's v19 ([`experiments/v19/`](../experiments/v19/README.md), `--script-model`, on by default in known mode). It catches 185 of the 207 missed malware packages with a script (the keyword rule 173) and flags 7 instead of 18 of 1,302 harmless ones, and has taken over the keyword rule's vote. It does not recognise "download and run" (`curl … | sh`), because balancing the two sides cuts every malware script to 19 characters. Open: count malware scripts whole, or let the keyword rule vote as well.
- **Combining.** The grammar feeds the count model instead of judging separately, so the same evidence is not counted twice. Final rule: flag if NCD gives a known hit **or** the count-model score is above τ, with τ chosen on the validation split for a target false-alarm rate; report which channel fired.

### Light and full mode

Idea of the repository owner, 2026-12-23. Not built, not measured. PackGuard ships with a model file that holds the grammar rules and both sets of counts, so that a user needs no reference sets.

| Mode | Needs | Gives |
|---|---|---|
| **Light** (default, if it proves good enough) | The model file | The count-model score |
| **Full** | The model file and the reference folders | Also the NCD views, which name the known malware a chunk copies |

- **Why.** With the p100 references one scan spends 84 s loading and peaks at 1,561 MiB (`experiments/v13/results/cost/`). Users of the light mode also never handle live malware.
- **File size** is a design choice, not a result of how much was read: the count tables have a fixed size. A file over GitHub's 100 MB limit goes into a release, as the Stage 2 model does.
- **Updates.** New samples add to the counts. The grammar stays frozen between releases, because new rules rename the blocks and make the old counts useless; a new grammar means counting everything again.
- **Test.** Build the file without any test package, by publish date, and compare references only, model only, and both on the same packages.

**The data it is counted from** has its own spec, confirmed by the owner on 2026-12-23: [`specs/light-mode-data.md`](../specs/light-mode-data.md). In short: every different real malware package from the public lists (about 10,000) and the same amount of real benign code from npm, labels that never come from PackGuard, 1,000 packages of each side read to measure how many labels are wrong, and a test part that shares no name and no file with the rest. The owner chose quality and balance over quantity, so the terabytes first considered are not collected; whether more benign code would help is not measured.

Papers:
- Fass et al., "JaSt: Fully Syntactic Detection of Malicious (Obfuscated) JavaScript" (DIMVA 2018)
- Fass et al., "JStap: A Static Pre-Filter for Malicious JavaScript Detection" (ACSAC 2019)
- Moog et al., "Statically Detecting JavaScript Obfuscation and Minification Techniques in the Wild" (DSN 2021)
- Sejfia and Schäfer, "Practical Automated Detection of Malicious npm Packages" (ICSE 2022, Amalfi)
- Huang et al., "DONAPI: Malicious NPM Packages Detector using Behavior Sequence Knowledge Mapping" (USENIX Security 2024)
- Gage, "A New Algorithm for Data Compression" (C Users Journal, 1994): byte pair encoding
- Larsson and Moffat, "Off-Line Dictionary-Based Compression" (Proceedings of the IEEE, 2000): Re-Pair
- Cleary and Witten, "Data Compression Using Adaptive Coding and Partial String Matching" (IEEE Transactions on Communications, 1984): PPM
- Willems, Shtarkov and Tjalkens, "The Context-Tree Weighting Method: Basic Properties" (IEEE Transactions on Information Theory, 1995)
- Bratko et al., "Spam Filtering Using Statistical Data Compression Models" (JMLR 2006)

## 5. The distance

- Check compressor window and block-size effects against the 64 KiB dictionary and 8 KB chunks.
- Short-chunk bias: NCD is unreliable on small inputs, which is why raw JavaScript chunks under 256 bytes are ignored. Normalised-view chunks (including normalised decoded payloads) have no such floor, and they cause 36 of the 69 benign false alarms at 100% references (`experiments/v10/`). A length-dependent threshold may recover some of them.
  - Done 2026-12-11: known mode leaves normalised chunks under 256 bytes out (`-M 256`); benign flagged 69 → 33 of 600, recall 98.0% → 97.6% at 100% references ([`experiments/v11/`](../experiments/v11/README.md)).
- Try the successors of LZJD and other compression distances.
- Use the k nearest references instead of the single closest: several close references from one family are stronger evidence than one accidental match. Plan: [`specs/stage1-k-nearest.md`](../specs/stage1-k-nearest.md).
  - Done 2026-12-23: built with `packguard calibrate`, which chose the single closest reference (R1) on the p100 references, so there is no gain on this dataset: 97.6% recall and 5.5% benign flagged, as in v11. The nearest alternative halved the false alarms in calibrate's own measurement but lost 2.6 points of recall. Kept in the code, because Stage 1 is not optimised for this dataset; rerun calibrate when the references change or a new view is added ([`experiments/v12/`](../experiments/v12/README.md)).

### Compressor improvement in stages

Today: raw LZMA2 (xz) with a 64 KiB dictionary, 8 KiB chunks with 4 KiB overlap, NCD on top. Each stage answers one question; the result decides whether the next is worth doing. Do stages 0–2 first: they need little code and show how much the later stages can gain. Stop by the rule in "When to stop".

- **Stage 0: one fixed bench.** Every compressor stage is judged on the same time-split validation set (the one in [`specs/stage1-k-nearest.md`](../specs/stage1-k-nearest.md)): recall at a fixed false-alarm rate, plus scan time. The test sets are scored only at the end, so no stage is tuned on them.
- **Stage 1: measure the compressor.** Is NCD(x, x) close to 0 on 8 KiB chunks? Is NCD(x, y) close to NCD(y, x)? How does NCD move with chunk length on unrelated code? That curve is the noise floor and shows whether a fixed threshold makes sense.
- **Stage 2: tune LZMA.** Literal and position bits (`lc`, `lp`, `pb`), `nice_len`, preset, chunk size (4, 8, 16 KB) and chunk overlap, together with the dictionary bullet above.
- **Stage 3: other compressors.** Compare xz with zstd, PPMd and brotli. Brotli's built-in dictionary of web text already covers common JavaScript boilerplate, which may cut accidental matches on shared or generated code. Judge on accuracy against time; the answer may be a fast compressor as a first pass and an accurate one as the second.

Papers:
- Cebrián et al., "Common Pitfalls Using the Normalized Compression Distance: What to Watch Out for in a Compressor" (2005)
- Raff and Nicholas, "An Alternative to NCD for Large Sequences, Lempel-Ziv Jaccard Distance" (KDD 2017)
- Raff and Nicholas, "Malware Classification and Class Imbalance via Stochastic Hashed LZJD" (2017)
- Raff et al., "A New Burrows Wheeler Transform Markov Distance" (AAAI 2020)
- Jiang et al., "'Low-Resource' Text Classification: A Parameter-Free Classification Method with Compressors" (ACL Findings 2023), together with the published critiques of its evaluation

## 6. The reference sets (finished)

Observation so far: every time the malware and benign reference sets grew, detection improved and false alarms dropped. Stage 1 is a nearest-neighbour detector, so its bottleneck is coverage.

### Learning curve

- Scan one fixed test set with 10%, 25%, 50% and 100% of the references and plot recall and false alarms against reference size.
- Still rising at 100%: collecting more data is the cheapest improvement.
- Flat: data is used up, and the techniques in the other sections are where the gain is.

### Rules while growing

- Grow malware and benign references together. More malware references alone should raise false alarms; the benign set pulls them back down.
- Watch for leakage: the larger the reference set, the more likely a test package or another version of it is also a reference.
- Data cannot fix a family that appears after the references were collected.

### Selection

- Pick representatives per family (medoids from clustering) instead of static ratios. This can give the accuracy of a much larger set at the cost of a small one, and removes noisy references.

### More malware sources

- Backstabber's Knife Collection (Ohm et al., 2020), MalwareBench, sample zips over 1 MiB, `compromised_lib` samples.

### Benign references from the npm registry

The full registry archive is over 20 TB. Do not mirror it; sample it.

- Latest version only: old versions are near-duplicates.
- Mix the most-downloaded packages with a random draw from the long tail.
- Cap the tarball size, as with the 1 MiB limit for malware.
- Skip packages with no JavaScript.
- Deduplicate while collecting: drop a package whose chunks have all been seen.
- Fetch tarballs one at a time from `registry.npmjs.org` with parallel connections; take names and metadata from the registry's replication feed and download counts from npm's downloads API.
- Only take packages that are a few months old and have real download numbers, so that malware not yet taken down does not become a benign reference.
- Record every publish date, for the time split.
- Rough size estimate, not measured: 50,000–100,000 packages should be a few GB to a few tens of GB.

## 7. Robustness against an attacker who knows the design

- Abusing the benign veto: can malicious lines interleaved inside a copy of a popular library make the chunk closer to benign than to malware?
- Padding beyond what repeat collapsing removes.

Paper:
- Fass et al., "HideNoSeek: Camouflaging Malicious JavaScript in Benign ASTs" (CCS 2019)

## 8. Context for the write-up

- Ohm et al., "Backstabber's Knife Collection: A Review of Open Source Software Supply Chain Attacks" (DIMVA 2020)
- Ohm et al., "SoK: Practical Detection of Software Supply Chain Attacks" (ARES 2023)
- Ladisa et al., "SoK: Taxonomy of Attacks on Open-Source Software Supply Chains" (IEEE S&P 2023)
- Duan et al., "Towards Measuring Supply Chain Attacks on Package Managers for Interpreted Languages" (NDSS 2021)
- Baseline: GuardDog on the same test data.

## Suggested order

| Weeks | Work |
|---|---|
| 1–2 | Measurement: full sets, held-out benign, time split, real obfuscators, learning curve |
| 3–5 | Version-diff scoring |
| 6–8 | AST view and de-obfuscation pre-pass |
| 9–10 | Distance and k-nearest experiments, reference selection |
| 11–12 | Robustness tests, single combined mode, final numbers against GuardDog |

### Queue

Order set by the repository owner on 2026-12-23, after the AST view (v13):

1. De-obfuscation pre-pass (section 4), as v14: [`specs/stage1-deobfuscator.md`](../specs/stage1-deobfuscator.md). **Done 2026-12-24.**
2. Count models (section 4), moved ahead of the grammar layer by the owner on 2026-12-24, because they work without it and give the baseline it has to beat. **Trial done 2026-12-24 and passed** ([`experiments/v15/`](../experiments/v15/README.md)). Then the install-script rule of `--mode new` for known mode, chosen by the owner to go first: **done 2026-12-24**, `--script-rule`, on by default in known mode, 1,821 instead of 1,802 of 1,846 malware packages caught ([`experiments/v16/`](../experiments/v16/README.md)). The JavaScript model went into the scanner and the app: **done 2026-12-25** ([`experiments/v17/`](../experiments/v17/README.md)); the one of install scripts is dropped by the owner. Light and full mode follow after that.
3. Grammar layer (section 4), switched on only if it beats the count model alone. **Done 2026-12-25** ([`experiments/v18/`](../experiments/v18/README.md)): built into the scanner and the app, gain not proven, so off by default. It was the last feature planned here.
   - Added by the owner on 2026-12-26: install scripts, traced and counted, as v19: [`specs/stage1-install-tracing.md`](../specs/stage1-install-tracing.md). **Done 2026-12-26** ([`experiments/v19/`](../experiments/v19/README.md)): the count model of install commands and reading started files under any name passed and are on in known mode; the keyword rule on started files failed (99 of 591 harmless packages flagged) and has no vote.
   - Added by the owner on 2026-12-27: names that stay visible, and points for telling words, as v20: [`specs/stage1-fixed-names.md`](../specs/stage1-fixed-names.md). **Done 2026-12-28** ([`experiments/v20/`](../experiments/v20/README.md)): the views now hide only what an author can choose, on by default in known mode (1,753 instead of 1,717 of 2,000 malware packages caught, 152 instead of 134 of 1,949 harmless ones flagged, the limit was 153; on the six test sets the same 1,822 of 1,846 malware packages and 44 instead of 34 of 600 harmless ones); the points caught 13 packages that everything else misses, 20 were needed, so they are off.
4. Obfuscated benign references. **Starts only when the owner says so**, and is decided again after steps 1 to 3.

Why step 4 can wait: the 162 of 200 flagged benign packages in v13 were obfuscated on purpose. None of the 600 benign test packages and none of the 1,949 benign references holds `javascript-obfuscator` output (names such as `_0x1a2b` 20 times or more in one file), so the case looks rare in practice. Step 1 shrinks the problem as well: v13's real-tools test, repeated in v14 on packages that were not used there, flags 10 of 200 benign packages after the tool's default instead of 151. What is left for step 4 is mainly the high preset (41 of 100).

Left out of step 1 by the owner on 2026-12-23, each a possible task of its own:

- **Calculator for unknown decoders:** a small interpreter in C that can only compute with text and numbers. Step 1 counts the files its patterns cannot solve; that number decides. Counted 2026-12-24: at most 10 of the 8,440 malware references, from 4 package names, could need it, so it is not worth a task on this data.
- **Real decryption (AES):** 141 malware references contain decryption code, but most of it decrypts something that is not in the package. 25 run code they made from text, and 22 have a literal key in the file.
- **Shuffled code blocks** and fake branches: 50 malware references.

## When to stop

Stage 1 has reached its practical ceiling when a new technique moves recall or false alarms by less than the noise of the test set on the time-split data, and the learning curve is flat.
