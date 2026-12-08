## False alarms by cause

Main cause per flagged benign package (600 held-out benign packages, `--mode known -B`).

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

## Likely kind of the 29 packages flagged only at 125%

Judged from the benign side only: the malware text they matched is no longer on disk.

| Likely kind | Packages |
|---|---:|
| 1 Shared template or generated boilerplate | 8 |
| 2 Accidental match | 6 |
| 3 Short chunk (under 256 B) | 11 |
| 4 Minified or bundler-generated code | 1 |
| 7 Library code copied into a malware reference | 3 |

## Packages flagged only by normalised chunks under 256 bytes

| Run | Packages | % of flagged |
|---|---:|---:|
| p100 | 36 | 52.2% |
| p125 | 45 | 48.9% |

## Checks

- Totals reproduced from the reports: 69/600 (100%) and 92/600 (125%).
- Cause counts add up to both totals.
- Script cause changed by hand for 32 of 98 packages.
- Benign packages with an OSV `MAL-` advisory or an npm security holding version: 0.
