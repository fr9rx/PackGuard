# v20: names that stay visible, and points for telling words

The spec is [`specs/stage1-fixed-names.md`](../../specs/stage1-fixed-names.md). This file was written and pushed before the first score was opened; results are added below the
line "Results" and change nothing above it.

## Settled before the first score

### Which names stay visible

`scripts/list_names.js` asks Node and a browser for the names they define, `scripts/list_programs.ps1` and Debian's package lists give the programs, and
`scripts/choose_names.js` turns both into `src/platform_names_data.c`. No malware is involved.

- Read from Node 26.13.0 on Windows, Node 20.19.2 on Linux and Chrome 159.
- Chosen by hand are whole modules, interfaces and globals per kind of the spec (network, files, processes and commands, the computer, running code, encoding), never
  single names of them. That gives 929 names, 66 of them real global variables, and 59 module names.
- A name that the language or a module for general use (events, stream, util, path, assert, console, timers, url) defines too stays hidden, for example `on`, `write`,
  `resolve` and `toString`. The exceptions are `exec` and `hostname`, which the spec names itself, and the language's own names for encoding, such as `fromCharCode`.

**A name counts by where it stands**, because an author can call a variable `exec` but cannot rename a property of `os`:

| Place | Visible |
|---|---|
| after a dot, as a key of an object or pattern, as an imported name, in `a['name']` | all 929 names |
| alone | only the 66 globals, such as `fetch` and `eval`; everything else there is a variable |

The 54 words that were always kept stay as they were. A variable that shares its name with a global (`const crypto = require('crypto')`) stays visible although it could be
renamed. That is a known gap.

### Strings

`string_token()` in `src/platform_names.c` decides in this order; everything else stays `S`:

1. `"child_process"`: the exact name of a built-in module, without `node:`.
2. `"WEB"`: starts with http, https, ws, wss or ftp, or is a host name under com, net, org, edu, gov or mil.
3. `"SECRET"`: holds the path of a file or folder in which a known tool keeps keys or passwords (npm, Yarn, PyPI, netrc, git, OpenSSH, AWS, Azure, kubectl, Docker, GnuPG,
   PostgreSQL, MySQL, Vault, Terraform, shell histories, `.env`, `/etc/passwd`, `/etc/shadow`).
4. `"IP"`: an IPv4 or IPv6 address.
5. `"CMD"`: starts with one of 1,634 programs that Debian, Windows or Node bring and has an option, path, variable, shell operator or address after it.

### Length

Visible names make the text longer. The minimum of 256 bytes (`-M`) and the 16 bytes of a repeated block are therefore compared with `plain_length()`, the length the same
text has with all names hidden. For every file, hiding the names again gives exactly the old text of the syntax tree; `tests/plain_length_test` checks that.

### Part 1

- Old and new view are measured in one run on the packages of v13's calibrate sample (`src/measure_views.c`): 2,000 malware and 1,949 harmless ones, each without its own
  name in the references, rule R1, the limits of `--mode known`. The raw view does not change. It is measured again only where the old view flags a package and the new one
  does not, and for about 1 package in 32 as a check of v13's numbers.
- The count model is counted again on the new text in v15's five parts with the same rule for its setting (at most 0.6% of the harmless packages inside the counted parts).
  With more than 253 words a word needs 16 bits, so only order 3 is tried, with windows of 64, 256 and 1,024 tokens.
- The model of install scripts is v19's and reads no JavaScript. The grammar model stays on the old text and is not counted again.
- Pass: at least 20 below the old view's malware and at most 19 above its harmless packages, all three checks together. With v19's numbers that is 1,697 and 153.

### Part 2

- **Words:** the visible names, the module names, the four kinds of strings, and `require`, `module`, `exports`, `process`, `console`, `Buffer`, `global`, `window`, `document`.
  Words of the language never count. They are read from the syntax tree before repeated blocks are dropped, once per package.
- **Shares** are taken over unrelated groups (v15's groups of packages that share a name or a file) of packages with JavaScript, each as (n + 0.5) / (groups + 1), so a share of 0
  gives no endless points. A word needs at least 5 groups, both sides together. Words with 0 points or fewer are dropped.
- **Tried:** leaving out words with fewer than 0, 2 or 4 points, and budgets of 0.1%, 0.2%, 0.3% and 0.6% of the harmless packages. The strictest budget at which a setting
  still catches 24 missed packages inside the four counted parts wins, and there the setting that catches the most; if none does, 0.6%.
- For every part, words, points, setting and threshold come from the other four, and the threshold from scores that leave out a second part.
- Pass: at least 20 packages that everything else misses, at most 19 harmless ones more, and at most 33 of the 591 packages that start a file at install. Those 591 are scored
  with the points that would ship, counted over all five parts.

### Measured as well, decides nothing

- **New harmless packages:** up to 1,000 names drawn at random from all 4,777,506 npm names (seed 20), with false alarms by package size.
- **New malware: there is none.** DataDog lists 25,267 packages in `malicious_intent`. 24,855 are in the index of November, the other 412 are over 20 MB and were left out then
  too, and no package is dated after 2026-10-12. No other source was approved.
- **Renamed malware:** 300 malware packages of the calibrate sample (seed 20) with 512 to 65,536 bytes of JavaScript, as in v13's test with real tools, whose files terser
  renames without any other change (`compress: false`, `mangle: {toplevel: true}`). Properties, modules and strings stay, as in code that still has to run. Counted is how many
  are still found when the original is a reference.
- **Rewritten by real tools:** v13's targets, with both views.
- **The six test sets**, once, at the end.
- **Cost:** time and memory of the same scan before and after.

## Results
