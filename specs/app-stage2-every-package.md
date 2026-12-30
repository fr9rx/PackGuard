# Stage 2 reads every package, three verdicts, and new motion in the app

Confirmed by the owner on 2026-12-30 and built the same day; the fork is ready as a local repository and waits for the owner's
yes. Builds on [`packguard-app.md`](packguard-app.md) and
[`light-mode.md`](light-mode.md); where they differ, this one counts.

## Goal and why

Until now Stage 2 read only what Stage 1 flagged, so what Stage 1 missed was lost for good: light mode misses about 29% of
the newest malware. Now both stages judge every package, and the app says plainly what they agree on. The app also gets the
motion of ten small interface animations that the owner picked.

## Verdicts

| Stage 1 | Stage 2 | Shown as |
|---|---|---|
| flags | flags | **Malicious** |
| flags | does not flag | **Flagged**, with "only Stage 1" |
| does not flag | flags | **Flagged**, with "only Stage 2" |
| does not flag | does not flag | **Harmless** |
| flags | did not run (off, missing, failed, no code to read) | **Flagged**, with "Stage 2 did not check it" and why |
| does not flag | did not run | **Not flagged**, with "Stage 2 did not check it" and why; never "Harmless" |

A package that could not be read stays **Not judged**. One that neither stage flags but that has bundled packages nobody read
stays "Not judged", too. Of a very large package Stage 2 reads only the first 4 MiB, what runs first at the front, because
otherwise it needs more memory than most computers have; the verdict then says so (added while building). Results in the history from before keep working: "cleared by Stage 2" reads as flagged by Stage 1 only.

## Definition of done

- With Stage 2 on, every package that has code is put to it, in all three modes, flagged by Stage 1 or not. Stage 1's answer
  shows at once and Stage 2's follows.
- A light mode report holds the package's code when it is asked for, flagged or not.
- Waiting reports cannot fill the memory.
- The filter, the counts at the gates, the box of a package, the export and the history use the new verdicts.
- The animations below work with the mouse and the keyboard, and are off with reduced motion.
- 60 fps with 5,000 packages (`--bench flow`), all tests pass, a picture of every animation was looked at, the installer builds.
- Light mode ships the owner's 47 strong rules if the real scan confirms them.

## Animations

| Name | What it does | Where |
|---|---|---|
| Toggle squash | The knob stretches while it slides | All switches, stronger than before |
| Hold to delete | It has to be kept pressed; let go and it runs back | Delete and Delete all in History, deleting a rule |
| Gliding tab | The front of the highlight leaves first, the back catches up | The bar on top, all segments |
| Menu from the button | Grows out of the exact spot that was clicked | "Add an action…"; the box of a package already does |
| Skeleton handoff | A grey shimmer turns into the real thing, and nothing jumps | Rows of the list that wait |
| Button to progress | The button is the loading bar, then a button again | Scan; pressing it while it runs stops the scan |
| Search unroll | The icon opens into the field, and what is next to it makes room | The search of the list |
| Drag tilt | The faster it is pulled, the more it swings | The box of a package |
| Elastic pull | Pulled too far, a page stretches and snaps back | All pages that scroll |
| Liquid fill | Fills like a glass, splashes, then is calm | The shield after a scan: green when all is harmless, orange when something is flagged, red when something is malicious |

## Liquid glass, asked for on 2026-12-30 while this was being built

The owner does not see enough of the glass: "Make the menus liquid glass, the gates liquid glass, about everything liquid
glass." So menus, lists, cards, buttons, switches, segments, messages and the gates are glass that visibly bends what lies
behind it, and the gates much more than before. Code and long text keep a calmer ground, so that they stay easy to read. The
60 fps above still count.

## The GPUI fork as a repository of its own

The owner wants the changed GPUI, which draws liquid glass on Windows, published and maintained as a fork. It keeps GPUI's
Apache-2.0 licence and says what was changed. The owner sees its name and its contents before anything is public.

## Limits

- Nothing in `stage 2 LLM Model/` is added, removed or changed. `frontend/vendor/` is not edited.
- No new library. The look stays the app's glass.
- No animation may delay a verdict, hide one, or show one before it is known.
- Pull request 55 is not touched; this is a branch of its own.

## Ask first before

Pushing, opening a pull request, installing the app on the owner's PC, making the fork's repository public.
