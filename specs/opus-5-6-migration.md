# Spec: move the Claude setup to Opus 5.6

Status: done (confirmed and built 2026-12-22)

## Purpose

Move the Claude setup used for PackGuard to Opus 5.6, following Anthropic's official guides:

- https://platform.claude.com/docs/en/models/opus-5-6/migration-guide
- https://platform.claude.com/docs/en/build-with-claude/prompt-engineering/prompting-claude-opus-5-6

PackGuard has no code that calls the Claude API, so the guide's API changes do not apply. Only
instruction and settings files change.

## Deliverable

A finished change:

1. `CLAUDE.md`, agent list only: Opus 5.5 becomes 5.6 and Sonnet 5.5 becomes 5.6. Haiku 5.5 stays,
   as it is the current Haiku.
2. `~/.claude/settings.json`: add `claude-opus-5-6` with an `autoCompactWindow` of 1000000. Keep the
   `claude-opus-5-5` entry.
3. `~/.claude/PROMPT_CHECK.md`, a targeted update that keeps all 14 points:
   - cite the official Opus 5.6 guides;
   - ask how polished visual work should be, as the model keeps it simple unless asked;
   - ask how much detail written work needs, as the model writes concisely;
   - ask how widely to read for research, as the model can read more than needed;
   - ask whether a word or character limit is strict, as the model can go slightly over;
   - ask who does the work in a time estimate, as the model assumes it does.
4. This spec.

## Scope

Leave alone: the asking and stop-and-ask rules in `PROMPT_CHECK.md` (no needless stops were seen, so
the guide's check-in text is not added), `SUBAGENTS.md`, `stage 2 LLM Model/`, dataset files, and the
uncommitted docs already in the working tree. No commit.

## Pause conditions

Ask before touching any other file.

## Definition of done

- No "Opus 5.5" or "Sonnet 5.5" left in `CLAUDE.md` or `PROMPT_CHECK.md`.
- `settings.json` parses as JSON and has both model entries.
- The diff shows only the changes above.
