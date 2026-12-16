# Spec: Stage 2 v8 handoff for an outside tester

Status: done (confirmed and built 2026-12-16)

## Purpose

A friend of the maintainer will build and test a Stage 2 v8 model. They must be able to use the
same test sets as the v3 to v7.3 Stage 2 tests without building a new dataset, and their AI coding
assistant must understand the repository, where the files are and how to run the tests.

## Deliverable

A finished change, pushed as a pull request to the public `fr9rx/PackGuard` repository:

1. `docs/stage2-v8-handoff.md`, for the friend: what PackGuard is, malware safety, the download URL,
   how to unzip (password `infected`), the layout of `benign/`, `known/`, `new/` and `manifests/`,
   GPU or cloud machine setup, running v7.3 as the baseline and v8 on the three sets, the results
   table format of `docs/STAGE2_V7_3_RESULTS.md` (the brief said v7.2; v7.3 is the newest), and how the maintainer starts and stops the link.
2. `AGENTS.md` at the repository root, for the friend's AI: project map, where the data and models
   are, the test commands and the rules (v8 code in `experiments/stage2-v8/`, never touch
   `stage 2 LLM Model/`, no extracted malware in git, malware only in Linux, WSL or a VM, never run
   `npm` or `node` on samples, the comment rules of `CLAUDE.md`).
3. This spec.

## Server work (no pauses, as chosen)

- `/root/pg-share/pg-test-sets.zip`: encrypted zip (password `infected`) of `/root/pg-test-sets`
  `benign/`, `known/`, `new/`, `manifests/`, `run_stage2_all.sh`, and the v7.3 harness scripts and
  report from `diag73/`. Added during the build, because the harness's `report` phase reads them:
  the per-package rows of v3 (`stage2/*/results.csv`), v6, v7, v7.1, v7.2 and v7.3, the v5 sample,
  `diag6/common.py` (imported by the harness) and the probe packages `pg-scan/rule-test/`.
  Result: 95,712,256 bytes, SHA-256 `4a0eaaca8892c0b14fc9b36b0945deba8c97d70764c29ced84ed03f51ea726c5`.
- `pgdata.fr9rx.org`: added to the existing Cloudflare tunnel, routed to nginx on `127.0.0.1` with
  HTTP basic auth, serving only that zip. Both configs are backed up first.
- The login is a random password in `/root/pg-share/CREDENTIALS` (mode 600). It never goes in git
  or in chat; the maintainer sends it.
- Lifetime: only during the download. After testing, the nginx site is left disabled; the handoff
  doc has the commands to enable and disable it.

## Definition of done

- [x] The zip holds the three sets with the same package counts as the server folders
      (`known` 11,050, `new` 9,085, `benign` 2,549); `unzip -t` reports no errors.
- [x] The URL returns 401 without a login and 200 with one (tested with curl), then the site is
      disabled again (502).
- [x] `paperplane.fr9rx.org` answers 200; `n8n.fr9rx.org` answers 404 outside its one webhook path,
      as its tunnel rule intends, and its rules are unchanged.
- [x] Every command in the docs matches real script names and flags in the repository.
- [x] The PR is open (fr9rx/PackGuard#42), with no Claude credit in commits or the PR.

## Scope

No edits to `stage 2 LLM Model/`, existing docs or code; no other server changes besides installing
the Debian `zip` package, which the archive needs (the server had no zip tool).

## Assumptions

- The friend's v8 takes the same input as v7.x's `package_dir_to_record()` / `stage2_scan_folder.py`.
- The URL is public; the password is private.
