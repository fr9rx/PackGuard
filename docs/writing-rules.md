# Writing rules for light mode

Light mode compares a package with counts of known malware and of harmless packages. Rules add what people know: "a package that sends all environment variables to a chat is malware". They are written as text, live inside the malware
file, and work together with everything else in it.

You can add your own in the PackGuard app (Advanced, Rules) or on the command line.

## A first rule

```
rule environment_to_chat
{
    meta:
        group = "exfiltration"
        about = "Sends all environment variables to a chat"
    strings:
        $hook = "discord.com/api/webhooks"
    condition:
        env.all -> web.send and $hook
}
```

This says: the package reads **all environment variables**, the result **goes into something it sends to the web**, and its code holds the address of a Discord hook.

## The parts

**`meta`** may be left out.

| Line | Meaning |
|---|---|
| `group = "..."` | Under which heading the app lists the rule |
| `about = "..."` | One sentence that people read when the rule matches |
| `strength = "strong"` | One match is enough to flag the package. A rule without this line and without points is strong too |
| `points = 1` to `9` | A weak rule. It flags nothing alone, but weak rules that match the same package add up, and from 10 points on they flag it |

Write `off` in front of `rule` to keep a rule without using it.

**`strings`** are texts or patterns to look for, each with a name that starts with `$`. It may be left out when the condition needs none.

```
$text    = "exact text"
$any     = "Any Case" nocase
$pattern = /curl +-[a-z]+/
$there   = "setup.exe" in names
```

Where to look:

| Place | What it is |
|---|---|
| nothing, or `in code` | The JavaScript of the package, after the work of scrambling tools has been taken off, with what is encoded in it |
| `in original` | The same JavaScript exactly as it was written |
| `in commands` | What the install scripts run, with what the started shell files run. A part that only starts a file of the package, such as `node setup.js`, is left out, because that file is read as code. Look for such a part `in manifest` |
| `in names` | The names of all files, one per line |
| `in manifest` | The file `package.json` |

A text needs at least 3 characters. In a text, `\"`, `\\`, `\n`, `\r`, `\t` and `\x41` have a meaning. A pattern knows letters, `.`, sets such as `[a-z]` and `[^"]`, groups `(a|b)`, repeats `*`, `+`, `?`, `{2,9}`, the kinds
`\d \w \s \D \W \S`, `^` at its start and `$` at its end for the start and end of a line. A pattern may stand for at most 255 letters when all its repeats are written out. Searching always takes a time that grows evenly with the size
of a package, so no pattern and no package can make a scan hang.

A file of rules holds at most 4 MiB, 4,096 rules, 16,384 texts and 2,048 patterns. Even within these limits thousands of slow patterns could take minutes on a large package. So the search has a budget for each package, which the rules that
come with PackGuard use a small part of. When it is used up, the search ends, a warning says so, the report has `"unfinished": true` with the rules and the reason in `"because"`, and **the package is flagged**: somebody may have filled it with
text that rules almost match, to hide the rest from them. If that happens with ordinary packages, your own rules are too slow. A pattern that begins with a rare letter is fast, one that begins with `.` or `[a-z]` and a long repeat is slow. A
pattern that several rules share costs only once.

The same happens when another limit leaves part of a package unread: a file that is too large, too deeply nested or too much work to take the obfuscator's work off, more than 64 pieces of encoded code in one file, more than 64 MiB of file names,
install scripts that start more than 2,000 files or scripts, or data that is handed on through so many functions that nobody can say where it ends up.

One limit is only mentioned, not flagged, because ordinary packages reach it (11 of 3,000): a file of more than 8 MiB is followed in parts of that size. Texts are found in all of it, but data that goes from one part to another is not seen, so
`file.read -> web.send` can miss it there. The report then has `"in_parts"` with the number of such files, and the app says it too.

**`condition`** says when the rule matches.

| Write | True when |
|---|---|
| `web.send` | The package does this anywhere |
| `web.send at load` | It does this as soon as it is loaded, without anybody calling it |
| `file.read -> web.send` | What it reads from a file goes into what it sends, also through variables, functions and objects |
| `$hook` | The text was found |
| `$hook -> web.send` | The text goes into what is sent. The same address in a message does not count |
| `any of them`, `all of them`, `2 of them` | So many of the texts of the rule were found |
| `2 of ($a, $key*)` | The same for some texts; `*` stands for the rest of a name |
| `actions < 15` | The package does fewer than 15 of the 64 kinds of things. Large programs do a bit of everything, so nearly every sign turns up in them somewhere. Malware mostly does little |
| `and`, `or`, `not`, `( )` | As usual; `and` binds more closely than `or` |

The names of all 64 actions, in words, are in the app. The command line lists them too:

```
packguard rules --model malware.model --json
```

## Strong or weak?

A strong rule has to be right alone. Everything that good packages sometimes do as well should be weak: a package that is hard to read is suspicious, but not guilty.

The 47 rules that come with PackGuard are all strong. They were picked out of 136 by counting: each one finds at least 3 names of malware that the others miss, and at least one such name for every harmless package that it flags. Together they
match 389 of 107,877 harmless packages, about 1 of 280 ([`experiments/v22`](../experiments/v22/README.md)).

A rule whose name ends with `_alone` matches only packages that do little else: fewer than 6 to 30 kinds of things, depending on the rule. A large program does a bit of everything, so there the same signs say less.

Rules that describe what a package **does** last longer than rules with an address or a name in them. Attackers change addresses every day.

## On the command line

```
packguard rules --check my-rules.txt                         say what is wrong with a file of rules, with line and column
packguard rules --check my-rules.txt some-package/ other.tgz try them on packages, without changing anything
packguard rules --model malware.model -o rules.txt           write the rules of a malware file to a text file
packguard rules --model malware.model --set rules.txt        put rules into it, in place of those it has
```

`--set` replaces all rules, so to add one, write the rules to a text file first and add yours there. The new file is written beside the old one and then takes its place, so stopping half-way leaves the old one whole. The limits in the malware file stay as they were measured. When you add many rules, measure them again with
`packguard light --limits`, because packages that rules flag use up some of the false alarms that you allow.

The same signs are found again in the report of a scan: every rule that matched, with its group, its sentence and the file.
