# Stage 1 false alarms: causes

Summary for the write-up. Method, per-package table and limits:
[`experiments/v10/`](../experiments/v10/README.md).

## Question

Stage 1 known mode (`--mode known -B`) flagged 69 of 600 held-out benign npm packages
(11.5%) with 100% of the references, and 92 of 600 (15.3%) with 125%, while malware
recall stayed at 98.0%. What causes these false alarms?

## Method

Every flagged package (98 across both runs) was traced to the chunks that set its flag,
their nearest malware and benign references, and the text on both sides, then read by
hand and given one main cause. Each package was also looked up on npm and OSV, to check
that its benign label is right.

## Result

| Cause | 100% refs | 125% refs |
|---|---:|---:|
| Short chunk under 256 B (normalised view) | 36 (52%) | 34 (37%) |
| Library code copied into a malware reference | 12 (17%) | 12 (13%) |
| Accidental match | 9 (13%) | 7 (8%) |
| Shared template or generated boilerplate | 8 (12%) | 6 (7%) |
| Minified or bundler-generated code | 4 (6%) | 4 (4%) |
| New reference added at 125% | 0 | 29 (32%) |
| Benign label wrong | 0 | 0 |
| **Total** | **69 (11.5%)** | **92 (15.3%)** |

## Findings

1. **Half of the false alarms come from tiny normalised chunks.** The 256-byte floor
   that protects against unreliable NCD on short inputs applies only to raw JavaScript
   chunks, not to normalised-view chunks (including normalised decoded payloads).
   Generic token shapes such as `module .exports ={I :S }` (24 bytes) then match
   malware exactly.
2. **Malicious clones of real libraries poison the references.** Many malicious
   packages copy or bundle a whole library (express, eth-block-tracker, eslint-scope,
   DOMPurify, playwright-mcp, react-router) and add a small payload. The real library
   then matches the clone.
3. **Templates and generated files** (istanbul coverage reports, create-next-app
   config, TypeScript and Babel helpers) appear in malware and benign packages alike.
   More benign references fix these: six false alarms disappeared at 125% because a
   new benign reference came closer than the malware match, in two cases the same kind
   of file (another ESLint config, another n8n node).
4. **Growing the references raised false alarms** because the added malware sources
   brought references full of templates, short files and copied library code.
5. **No benign label was wrong.** None of the 98 has an OSV malware advisory or an npm
   security holding version.

## Next step

Apply the 256-byte floor (or a length-dependent threshold) to normalised-view chunks,
including normalised payloads (plan section 5). It could remove at most 36 of the 69
false alarms (11.5% → 5.5%). Its cost in malware recall must be measured first. Then
remove copied library code from the malware references by diffing each clone against
the original library (plan section 3): at most 12 more, so at least 21 of 69 (3.5%)
would remain. These are upper bounds, not re-scored results.

## Result of the next step (2026-12-11)

Known mode now leaves normalised chunks under 256 bytes out of the verdict (`-M 256`,
[`experiments/v11/`](../experiments/v11/README.md)). It removes all 36 short-chunk false
alarms and costs 8 of 1,846 malware detections:

| References | Recall before → after | Benign flagged before → after |
|---|---|---|
| 100% | 98.0% → 97.6% (1,810 → 1,802) | 11.5% → 5.5% (69 → 33 of 600) |
| 125% | 98.0% → 97.7% (1,810 → 1,804) | 15.3% → 7.8% (92 → 47 of 600) |

The next cause to address is library code copied into malware references (12 of the
remaining 33 at 100%).
