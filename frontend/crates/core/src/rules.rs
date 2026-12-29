//! The written rules of a malware file, as the app changes them. Only the scanner reads their language and finds
//! mistakes in it; what is here keeps the source of every rule that nobody changed, byte for byte.

use serde::Deserialize;
use std::collections::HashSet;
use std::ops::Range;

/// From how many points on weak rules flag a package together.
pub const POINTS_LIMIT: u8 = 10;
const NAME_MOST: usize = 64;
const BLANKS: [char; 4] = [' ', '\t', '\r', '\n'];

/// Where a text is looked for: the code with the work of obfuscators taken off, the code as it was written, what
/// install scripts run, the names of all files, or package.json.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Place {
    #[default]
    Code,
    Original,
    Commands,
    Names,
    Manifest,
}

impl Place {
    pub const ALL: [Place; 5] = [
        Place::Code,
        Place::Original,
        Place::Commands,
        Place::Names,
        Place::Manifest,
    ];

    /// The word that rules have for this place.
    fn word(self) -> &'static str {
        ["code", "original", "commands", "names", "manifest"][self as usize]
    }
}

/// How a text is meant: letter by letter, with codes such as `\n` in it, or as a pattern.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TextKind {
    #[default]
    Plain,
    Codes,
    Pattern,
}

impl TextKind {
    pub const ALL: [TextKind; 3] = [TextKind::Plain, TextKind::Codes, TextKind::Pattern];
}

/// A text a rule looks for. The name has no `$`, and a plain value has no backslashes in front of its signs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleText {
    pub name: String,
    pub value: String,
    pub kind: TextKind,
    pub nocase: bool,
    pub place: Place,
}

/// What a rule says. One with 0 points is strong and flags a package alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rule {
    pub name: String,
    pub group: String,
    pub about: String,
    pub points: u8,
    pub off: bool,
    pub texts: Vec<RuleText>,
    pub condition: String,
}

/// What is wrong with the source of rules, and where; lines and columns count from 1, columns in bytes.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Problem {
    pub line: usize,
    pub column: usize,
    pub what: String,
}

/// A text as the scanner gives it, with its value as the source has it.
#[derive(Clone, Debug, Deserialize)]
struct ReadText {
    name: String,
    value: String,
    pattern: bool,
    nocase: bool,
    place: Place,
}

/// A rule as the scanner gives it, with the bytes it takes in the source.
#[derive(Clone, Debug, Deserialize)]
struct ReadRule {
    name: String,
    group: String,
    about: String,
    points: u8,
    off: bool,
    start: usize,
    end: usize,
    condition: String,
    texts: Vec<ReadText>,
}

/// What the scanner says about the source of rules: the actions it knows, and either what is wrong or every rule.
#[derive(Clone, Debug, Deserialize)]
pub struct Reading {
    pub source: String,
    pub actions: Vec<String>,
    pub problem: Option<Problem>,
    rules: Vec<ReadRule>,
}

/// Returns a value without its backslashes, or `None` when it has codes other than those for `"` and the backslash.
fn plain(value: &str) -> Option<String> {
    let mut text = String::new();
    let mut letters = value.chars();
    while let Some(letter) = letters.next() {
        text.push(match letter {
            '\\' => letters.next().filter(|next| ['"', '\\'].contains(next))?,
            letter => letter,
        });
    }
    Some(text)
}

/// Returns a text as it stands between quotes, so that every sign of it means itself.
fn quoted(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Returns a value with a backslash in front of every `end` that would end it, leaving its own codes alone. With
/// `has_sets`, an `end` in square brackets does not end it.
fn closed(value: &str, end: char, has_sets: bool) -> String {
    let mut text = String::new();
    let mut is_in_set = false;
    let mut letters = value.chars();
    while let Some(letter) = letters.next() {
        match letter {
            '[' if has_sets => is_in_set = true,
            ']' => is_in_set = false,
            letter if letter == end && !is_in_set => text.push('\\'),
            _ => {}
        }
        text.push(letter);
        if letter == '\\' {
            text.extend(letters.next());
        }
    }
    text
}

impl RuleText {
    /// Takes a text as the scanner gives it.
    fn read(read: &ReadText) -> Self {
        let (kind, value) = match plain(&read.value) {
            _ if read.pattern => (TextKind::Pattern, read.value.clone()),
            Some(value) => (TextKind::Plain, value),
            None => (TextKind::Codes, read.value.clone()),
        };
        RuleText {
            name: read.name.trim_start_matches('$').into(),
            value,
            kind,
            nocase: read.nocase,
            place: read.place,
        }
    }

    /// Changes how the text is meant, and its value with it where it would mean something else.
    pub fn set_kind(&mut self, kind: TextKind) {
        match (self.kind, kind) {
            (TextKind::Plain, TextKind::Codes) => self.value = self.value.replace('\\', "\\\\"),
            (TextKind::Codes, TextKind::Plain) => {
                if let Some(value) = plain(&closed(&self.value, '"', false)) {
                    self.value = value;
                }
            }
            _ => {}
        }
        self.kind = kind;
    }

    /// Returns the line that stands for the text in a rule.
    fn source(&self) -> String {
        let name = self.name.trim().trim_start_matches('$');
        let is_pattern = self.kind == TextKind::Pattern;
        let value = match self.kind {
            TextKind::Plain => format!("\"{}\"", quoted(&self.value)),
            TextKind::Codes => format!("\"{}\"", closed(&self.value, '"', false)),
            TextKind::Pattern => format!("/{}/", closed(&self.value, '/', true)),
        };
        let nocase = match (self.nocase, is_pattern) {
            (true, true) => "i",
            (true, false) => " nocase",
            _ => "",
        };
        let place = match self.place {
            Place::Code => String::new(),
            place => format!(" in {}", place.word()),
        };
        format!("${name} = {value}{nocase}{place}")
    }
}

/// Returns a condition of several lines without the blanks that all lines but the first begin with.
fn dedent(condition: &str) -> String {
    let condition = condition.replace("\r\n", "\n");
    let blanks = |line: &str| line.len() - line.trim_start_matches([' ', '\t']).len();
    let rest = condition.lines().skip(1);
    let common = rest.filter(|line| !line.trim().is_empty()).map(blanks);
    let common = common.min().unwrap_or(0);
    let lines = condition.split('\n').enumerate().map(|(index, line)| {
        let cut = if index == 0 {
            0
        } else {
            common.min(blanks(line))
        };
        &line[cut..]
    });
    lines.collect::<Vec<_>>().join("\n")
}

impl Rule {
    /// Takes a rule as the scanner gives it.
    fn read(read: &ReadRule) -> Self {
        Rule {
            name: read.name.clone(),
            group: read.group.clone(),
            about: read.about.clone(),
            points: read.points,
            off: read.off,
            texts: read.texts.iter().map(RuleText::read).collect(),
            condition: dedent(&read.condition),
        }
    }

    /// Returns a rule that works and shows how one is made.
    fn example(name: String, group: &str) -> Self {
        Rule {
            name,
            group: group.into(),
            points: 3,
            texts: vec![RuleText {
                name: "text".into(),
                value: "example.invalid".into(),
                ..Default::default()
            }],
            condition: "$text".into(),
            ..Default::default()
        }
    }

    /// Returns whether the rule has `wanted`, in small letters, anywhere in it.
    pub fn has(&self, wanted: &str) -> bool {
        let own = [&self.name, &self.group, &self.about, &self.condition];
        let texts = self.texts.iter().map(|text| &text.value);
        own.into_iter()
            .chain(texts)
            .any(|text| text.to_lowercase().contains(wanted))
    }

    /// Returns a name for one more text of the rule.
    pub fn free_text_name(&self) -> String {
        let is_free = |name: &String| self.texts.iter().all(|text| text.name != *name);
        std::iter::once("text".to_owned())
            .chain((2..).map(|number| format!("text{number}")))
            .find(is_free)
            .unwrap_or_default()
    }

    /// Writes the rule anew, with `comments` at its top and lines that end in `line_end`, and returns where its
    /// condition begins.
    fn source(&self, comments: &[&str], line_end: &str) -> (String, usize) {
        let off = if self.off { "off " } else { "" };
        let mut text = format!("{off}rule {} {{\n", self.name.trim());
        for comment in comments {
            text += &format!("    {}\n", comment.trim_end());
        }
        text += "    meta:\n";
        for (name, said) in [("group", &self.group), ("about", &self.about)] {
            if !said.trim().is_empty() {
                text += &format!("        {name} = \"{}\"\n", quoted(said.trim()));
            }
        }
        text += &match self.points {
            0 => "        strength = \"strong\"\n".to_owned(),
            points => format!("        points = {points}\n"),
        };
        if !self.texts.is_empty() {
            text += "    strings:\n";
        }
        for line in self.texts.iter().map(RuleText::source) {
            text += &format!("        {line}\n");
        }
        text += "    condition:\n        ";
        let condition = self.condition.trim_end().replace('\n', "\n        ");
        let ended = |text: String| text.replace("\r\n", "\n").replace('\n', line_end);
        let head = ended(text);
        let length = head.len();
        (head + &ended(condition + "\n}"), length)
    }
}

/// Returns where the text in quotes or the pattern that begins at `at` is over, as the scanner sees it.
fn after_quoted(source: &[u8], at: usize) -> usize {
    let quote = source[at];
    let mut is_in_set = false;
    let mut next = at + 1;
    while next < source.len() && source[next] != b'\n' && (source[next] != quote || is_in_set) {
        match source[next] {
            b'[' if quote == b'/' => is_in_set = true,
            b']' => is_in_set = false,
            b'\\' => next += 1,
            _ => {}
        }
        next += 1;
    }
    (next + 1).min(source.len())
}

/// Returns where the comments in a piece of source are.
fn comments(source: &str) -> Vec<Range<usize>> {
    let bytes = source.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let rest = &bytes[at..];
        let (end, is_comment) = if rest.starts_with(b"//") {
            let line = rest.iter().position(|byte| *byte == b'\n');
            (at + line.unwrap_or(rest.len()), true)
        } else if rest.starts_with(b"/*") {
            let close = rest.windows(2).skip(2).position(|pair| pair == b"*/");
            (at + close.map_or(rest.len(), |close| close + 4), true)
        } else if matches!(rest[0], b'"' | b'/') {
            (after_quoted(bytes, at), false)
        } else {
            (at + 1, false)
        };
        if is_comment {
            found.push(at..end);
        }
        at = end;
    }
    found
}

/// Returns where the comment of a rule itself begins in the source between it and the rule before: what stands right
/// above it without an empty line, but not what stands beside the end of the rule before.
fn own_comment(gap: &str) -> usize {
    let mut from = gap.len();
    for comment in comments(gap).iter().rev() {
        let is_apart = gap[comment.end..from].matches('\n').count() > 1;
        let is_beside = !gap[..comment.start].contains('\n');
        if is_apart || is_beside {
            break;
        }
        from = comment.start;
    }
    from
}

/// Returns the source of a rule switched on or off, with everything else in it as it was.
fn switched(written: &str, off: bool) -> String {
    match written.strip_prefix("off") {
        Some(rest) if !off => rest.trim_start_matches(BLANKS).into(),
        None if off => format!("off {written}"),
        _ => written.into(),
    }
}

/// A rule as it was read: what it says, its source, and where its condition begins there.
#[derive(Clone, Debug)]
struct Origin {
    rule: Rule,
    written: String,
    head: usize,
}

impl Origin {
    /// Returns the comments of the rule outside its condition, which would be lost when it is written anew.
    fn comments(&self) -> Vec<&str> {
        let found = comments(&self.written[..self.head]);
        found
            .into_iter()
            .map(|place| &self.written[place])
            .collect()
    }
}

/// One rule of a book: what it says, the source in front of it, its own source, and how it was read.
#[derive(Clone, Debug)]
pub struct Entry {
    pub rule: Rule,
    pub is_deleted: bool,
    before: String,
    written: String,
    origin: Origin,
    is_new: bool,
}

impl Entry {
    /// Makes an entry of a rule that is not in the file yet.
    fn new(rule: Rule, comments: &[&str], line_end: &str) -> Self {
        let (written, head) = rule.source(comments, line_end);
        let origin = Origin {
            rule: rule.clone(),
            written: written.clone(),
            head,
        };
        Entry {
            rule,
            is_deleted: false,
            before: String::new(),
            written,
            origin,
            is_new: true,
        }
    }

    /// Returns the source of the rule.
    pub fn written(&self) -> &str {
        &self.written
    }

    /// Returns a new entry like this one with another name.
    fn renamed(&self, name: String, line_end: &str) -> Self {
        let rule = Rule {
            name,
            ..self.rule.clone()
        };
        Entry::new(rule, &self.origin.comments(), line_end)
    }
}

/// Takes the source of a reading apart into its rules and what stands behind the last one.
fn entries_of(reading: &Reading) -> Result<(Vec<Entry>, String), String> {
    if let Some(problem) = &reading.problem {
        return Err(format!("Line {}: {}.", problem.line, problem.what));
    }
    let odd = || "The scanner's answer does not fit the rules it was given.".to_owned();
    let source = &reading.source;
    let mut entries = Vec::new();
    let mut at = 0;
    for read in &reading.rules {
        let before = source.get(at..read.start).ok_or_else(odd)?;
        let written = source.get(read.start..read.end).ok_or_else(odd)?;
        let body = written.strip_suffix('}').ok_or_else(odd)?;
        let head = body
            .trim_end_matches(BLANKS)
            .strip_suffix(&read.condition)
            .ok_or_else(odd)?
            .len();
        let rule = Rule::read(read);
        entries.push(Entry {
            origin: Origin {
                rule: rule.clone(),
                written: written.into(),
                head,
            },
            rule,
            is_deleted: false,
            before: before.into(),
            written: written.into(),
            is_new: false,
        });
        at = read.end;
    }
    Ok((entries, source.get(at..).ok_or_else(odd)?.into()))
}

/// The rules of a malware file while they are changed, and their source with every change in it.
#[derive(Clone, Debug)]
pub struct RuleBook {
    entries: Vec<Entry>,
    after: String,
    saved: Reading,
    saved_rules: HashSet<String>,
    source: String,
    places: Vec<Range<usize>>,
    changed: Vec<bool>,
}

impl RuleBook {
    /// Makes a book of what the file holds, or says what is wrong with it.
    pub fn new(reading: Reading) -> Result<Self, String> {
        let (entries, after) = entries_of(&reading)?;
        let mut book = RuleBook {
            entries,
            after,
            saved: reading,
            saved_rules: HashSet::new(),
            source: String::new(),
            places: Vec::new(),
            changed: Vec::new(),
        };
        book.note_saved();
        Ok(book)
    }

    /// Notes which rules the file has.
    fn note_saved(&mut self) {
        let source = &self.saved.source;
        let rules = self.saved.rules.iter();
        self.saved_rules = rules
            .filter_map(|rule| source.get(rule.start..rule.end))
            .map(str::to_owned)
            .collect();
        self.put_together();
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Returns the source of all rules with every change.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Returns whether there is anything to save.
    pub fn is_changed(&self) -> bool {
        self.source != self.saved.source
    }

    /// Returns whether a rule is not in the file as it is now.
    pub fn is_rule_changed(&self, index: usize) -> bool {
        self.changed.get(index).copied().unwrap_or(false)
    }

    /// Returns how many rules are not in the file as they are now.
    pub fn changes(&self) -> usize {
        self.changed.iter().filter(|changed| **changed).count()
    }

    /// Returns how lines end in the file.
    fn line_end(&self) -> &'static str {
        if self.saved.source.contains("\r\n") {
            "\r\n"
        } else {
            "\n"
        }
    }

    /// Puts the source together. Rules that were not changed, and what stands between them, stay as they were; new
    /// ones get an empty line in front, and a deleted one takes the comment right above it along, unless it is the
    /// first, whose comment may be about the whole file.
    fn put_together(&mut self) {
        let line_end = self.line_end();
        let mut out = String::new();
        let mut needs_break = false;
        self.places.clear();
        for (index, entry) in self.entries.iter().enumerate() {
            let mut gap = entry.before.as_str();
            if entry.is_deleted {
                let own = own_comment(gap);
                gap = gap[..if index > 0 { own } else { gap.len() }].trim_end();
            }
            if out.is_empty() && index > 0 {
                gap = gap.trim_start();
            }
            let is_nothing = entry.is_deleted && gap.is_empty();
            if entry.is_new {
                while !out.is_empty() && !out.ends_with(&line_end.repeat(2)) {
                    out += line_end;
                }
            } else if needs_break && !is_nothing && !gap.starts_with(['\r', '\n']) {
                out += line_end;
                gap = gap.trim_start();
            }
            out += gap;
            let start = out.len();
            if entry.is_deleted {
                needs_break |= !is_nothing;
            } else {
                out += &entry.written;
                needs_break = entry.is_new;
            }
            self.places.push(start..out.len());
        }
        if needs_break && !self.after.starts_with(['\r', '\n']) {
            out += line_end;
        }
        out += &self.after;
        self.source = out;
        let is_changed = |(entry, place): (&Entry, &Range<usize>)| {
            entry.is_deleted || !self.saved_rules.contains(&self.source[place.clone()])
        };
        let pairs = self.entries.iter().zip(&self.places);
        self.changed = pairs.map(is_changed).collect();
    }

    /// Makes a rule say something else. One that says again what it said when it was read gets its old source back,
    /// and one that was only switched on or off keeps the rest of it.
    pub fn change(&mut self, index: usize, rule: Rule) {
        let line_end = self.line_end();
        let Some(entry) = self.entries.get_mut(index) else {
            return;
        };
        let origin = &entry.origin;
        let same = Rule {
            off: origin.rule.off,
            ..rule.clone()
        };
        entry.written = if same == origin.rule {
            switched(&origin.written, rule.off)
        } else {
            rule.source(&origin.comments(), line_end).0
        };
        entry.rule = rule;
        self.put_together();
    }

    /// Adds a rule to start from, and returns its number.
    pub fn add(&mut self, group: &str) -> usize {
        let rule = Rule::example(self.free_name("new_rule"), group);
        self.entries.push(Entry::new(rule, &[], self.line_end()));
        self.put_together();
        self.entries.len() - 1
    }

    /// Adds a copy right behind a rule, and returns its number.
    pub fn copy(&mut self, index: usize) -> usize {
        let name = self.free_name(&self.entries[index].rule.name);
        let copy = self.entries[index].renamed(name, self.line_end());
        self.entries.insert(index + 1, copy);
        self.put_together();
        index + 1
    }

    /// Deletes a rule. One that is in the file stays in the book, marked, so that it can be put back until then;
    /// a new one is gone at once. Returns whether it is gone.
    pub fn delete(&mut self, index: usize) -> bool {
        let is_gone = self.entries[index].is_new;
        if is_gone {
            self.entries.remove(index);
        } else {
            self.entries[index].is_deleted = true;
        }
        self.put_together();
        is_gone
    }

    /// Puts a deleted rule back.
    pub fn restore(&mut self, index: usize) {
        self.entries[index].is_deleted = false;
        self.put_together();
    }

    /// Goes back to what the file holds.
    pub fn revert(&mut self) {
        if let Ok(book) = RuleBook::new(self.saved.clone()) {
            *self = book;
        }
    }

    /// Takes other rules in place of all that are here, or says what is wrong with them.
    pub fn replace(&mut self, reading: &Reading) -> Result<(), String> {
        (self.entries, self.after) = entries_of(reading)?;
        self.put_together();
        Ok(())
    }

    /// Adds other rules to those that are here, with their comments. The same rule is not added twice, and one with
    /// a name that is taken gets a new one. Returns how many were added, or what is wrong with them.
    pub fn merge(&mut self, reading: &Reading) -> Result<usize, String> {
        let mut added = 0;
        for mut entry in entries_of(reading)?.0 {
            let own = self.entries.iter().filter(|own| !own.is_deleted);
            if own.clone().any(|own| own.written == entry.written) {
                continue;
            }
            let comment = entry.before[own_comment(&entry.before)..].to_owned();
            let name = self.free_name(&entry.rule.name);
            if name != entry.rule.name {
                entry = entry.renamed(name, self.line_end());
            }
            entry.before = comment;
            entry.is_new = true;
            self.entries.push(entry);
            added += 1;
        }
        self.put_together();
        Ok(added)
    }

    /// Notes that the file now holds what was read of it. Changes made since then stay changes.
    pub fn saved_as(&mut self, reading: Reading) {
        if reading.source == self.source
            && let Ok(book) = RuleBook::new(reading.clone())
        {
            *self = book;
            return;
        }
        self.saved = reading;
        self.note_saved();
    }

    /// Returns `name`, or one like it that no rule has yet.
    fn free_name(&self, name: &str) -> String {
        let is_free = |name: &String| {
            let mut own = self.entries.iter().filter(|entry| !entry.is_deleted);
            own.all(|entry| entry.rule.name != *name)
        };
        let short: String = name.chars().take(NAME_MOST - 5).collect();
        std::iter::once(name.to_owned())
            .chain((2..).map(|number| format!("{short}_{number}")))
            .find(is_free)
            .unwrap_or_default()
    }

    /// Returns in which line of the source a rule begins, from 1.
    pub fn line_of(&self, index: usize) -> usize {
        let start = self.places.get(index).map_or(0, |place| place.start);
        1 + self.source[..start].matches('\n').count()
    }

    /// Returns which rule a problem belongs to: the one it stands in, or else the last one before it, or the first.
    pub fn rule_at(&self, problem: &Problem) -> Option<usize> {
        let lines = self.source.split_inclusive('\n');
        let before: usize = lines
            .take(problem.line.saturating_sub(1))
            .map(str::len)
            .sum();
        let at = before + problem.column.saturating_sub(1);
        let mut rules = self.places.iter().zip(&self.entries);
        rules
            .rposition(|(place, entry)| !entry.is_deleted && place.start <= at)
            .or_else(|| self.entries.iter().position(|entry| !entry.is_deleted))
    }

    /// Says what is wrong with the rules after the scanner read them, and in which rule. A rule whose text makes the
    /// scanner see other rules than the book has, such as one with a `}` too many, is wrong as well.
    pub fn mistake(&self, reading: &Reading) -> Option<(usize, Problem)> {
        if let Some(problem) = &reading.problem {
            return Some((self.rule_at(problem).unwrap_or(0), problem.clone()));
        }
        let own: Vec<usize> = (0..self.entries.len())
            .filter(|index| !self.entries[*index].is_deleted)
            .collect();
        let ends = own.iter().map(|index| self.places[*index].end);
        let odd = ends
            .zip(reading.rules.iter().map(|rule| rule.end))
            .position(|(own, read)| own != read)
            .or_else(|| (own.len() != reading.rules.len()).then(|| own.len().saturating_sub(1)))?;
        let index = *own.get(odd)?;
        let problem = Problem {
            line: self.line_of(index),
            column: 1,
            what: "this rule ends too early, there is a } too many in it".into(),
        };
        Some((index, problem))
    }
}

/// Returns whether a sign can be part of a word of a condition.
fn is_word(letter: char) -> bool {
    letter.is_ascii_alphanumeric() || ['_', '.', '$'].contains(&letter)
}

/// Returns the words of a condition with the places where they begin.
fn words(condition: &str) -> impl Iterator<Item = (usize, &str)> {
    condition
        .split(|letter| !is_word(letter))
        .filter(|word| !word.is_empty())
        .map(|word| (word.as_ptr() as usize - condition.as_ptr() as usize, word))
}

/// Returns the actions that a condition names, each once, with what they are in words for people.
pub fn actions_in(condition: &str) -> Vec<(&str, &'static str)> {
    let mut found: Vec<(&str, &'static str)> = Vec::new();
    for (_, word) in words(condition) {
        if let Some(text) = crate::actions::text(word)
            && found.iter().all(|(known, _)| *known != word)
        {
            found.push((word, text));
        }
    }
    found
}

/// Returns a condition in which the text called `old` is called `new`, both without the `$`.
pub fn rename_text(condition: &str, old: &str, new: &str) -> String {
    let mut out = String::new();
    let mut at = 0;
    for (start, word) in words(condition) {
        let is_start = condition[start + word.len()..].starts_with('*');
        if word.strip_prefix('$') == Some(old) && !is_start {
            out += &condition[at..start];
            out += &format!("${new}");
            at = start + word.len();
        }
    }
    out + &condition[at..]
}

/// Returns what to put between two parts of a condition so that `word` stands there on its own. With `joins`, it gets an
/// "and" in front when something that can be true or false stands there already.
pub fn insertion(before: &str, after: &str, word: &str, joins: bool) -> String {
    let last = before.trim_end();
    let last_word = words(last)
        .last()
        .filter(|(at, word)| at + word.len() == last.len());
    let is_open = last.is_empty()
        || last.ends_with(['(', ',', '>'])
        || last_word.is_some_and(|(_, word)| ["and", "or", "not", "of"].contains(&word));
    let is_apart = |letter: char| letter.is_whitespace();
    let is_close = before.is_empty() || before.ends_with(is_apart) || before.ends_with('(');
    let blank = if is_close || word == ")" { "" } else { " " };
    let and = if joins && !is_open { "and " } else { "" };
    let has_room = after.starts_with(is_apart) || after.starts_with(')');
    let end = if has_room || word == "(" { "" } else { " " };
    format!("{blank}{and}{word}{end}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = "// About the file.\nrule first { condition: env.all } // beside first\n\n\
                          // About second.\n/* Two\n\n   parts. */\nrule second {\n    // inside\n    meta:\n        \
                          points = 4 /* few */\n    strings:\n        $a = \"a // b\" $b = /[/]\\/\"/i in commands\n    \
                          condition:\n        $a or // why\n            $b\n}\n\n// About third.\noff rule third { \
                          condition: file.read }\n// The end.\n";

    /// Returns what the scanner would say about SOURCE.
    fn reading() -> Reading {
        let rule = |name: &str, start: &str, end: &str, off: bool, condition: &str| {
            let start = SOURCE.find(start).unwrap();
            let end = start + SOURCE[start..].find(end).unwrap() + end.len();
            ReadRule {
                name: name.into(),
                group: "other".into(),
                about: String::new(),
                points: 0,
                off,
                start,
                end,
                condition: condition.into(),
                texts: Vec::new(),
            }
        };
        let text = |name: &str, value: &str, pattern: bool| ReadText {
            name: name.into(),
            value: value.into(),
            pattern,
            nocase: pattern,
            place: if pattern {
                Place::Commands
            } else {
                Place::Code
            },
        };
        let mut second = rule(
            "second",
            "rule second",
            "\n}",
            false,
            "$a or // why\n            $b",
        );
        second.points = 4;
        second.texts = vec![text("$a", "a // b", false), text("$b", "[/]\\/\"", true)];
        Reading {
            source: SOURCE.into(),
            actions: vec!["env.all".into(), "file.read".into()],
            problem: None,
            rules: vec![
                rule("first", "rule first", "}", false, "env.all"),
                second,
                rule("third", "off rule third", "}", true, "file.read"),
            ],
        }
    }

    fn book() -> RuleBook {
        RuleBook::new(reading()).unwrap()
    }

    #[test]
    fn untouched_rules_stay_byte_for_byte() {
        let mut book = book();
        assert_eq!(book.source(), SOURCE);
        assert!(!book.is_changed() && book.changes() == 0);
        let mut rule = book.entries()[1].rule.clone();
        assert_eq!(rule.condition, "$a or // why\n$b");
        let old = rule.clone();
        rule.about = "Says \"a\\b\"".into();
        book.change(1, rule);
        let changed = book.source().to_owned();
        assert!(changed.starts_with(&SOURCE[..SOURCE.find("rule second").unwrap()]));
        assert!(changed.ends_with(&SOURCE[SOURCE.find("\n\n// About third.").unwrap()..]));
        assert!(changed.contains(
            "rule second {\n    // inside\n    /* few */\n    meta:\n        group = \"other\"\n        \
             about = \"Says \\\"a\\\\b\\\"\"\n        points = 4\n    strings:\n        $a = \"a // b\"\n        \
             $b = /[/]\\/\"/i in commands\n    condition:\n        $a or // why\n        $b\n}\n"
        ));
        assert!(book.is_rule_changed(1) && book.changes() == 1);
        book.change(1, old);
        assert_eq!(book.source(), SOURCE);
    }

    #[test]
    fn switching_off_changes_one_word_only() {
        let mut book = book();
        for index in 0..3 {
            let mut rule = book.entries()[index].rule.clone();
            rule.off = !rule.off;
            book.change(index, rule);
        }
        let wanted = SOURCE
            .replace("rule first", "off rule first")
            .replace("rule second", "off rule second")
            .replace("off rule third", "rule third");
        assert_eq!(book.source(), wanted);
        assert_eq!(book.changes(), 3);
        book.revert();
        assert_eq!(book.source(), SOURCE);
    }

    #[test]
    fn a_deleted_rule_takes_only_its_own_comment_along() {
        let mut book = book();
        assert!(!book.delete(1));
        let wanted = "// About the file.\nrule first { condition: env.all } // beside first\n\n\
                      // About third.\noff rule third { condition: file.read }\n// The end.\n";
        assert_eq!(book.source(), wanted);
        book.delete(0);
        book.delete(2);
        assert_eq!(
            book.source(),
            "// About the file.\n// beside first\n// The end.\n"
        );
        for index in 0..3 {
            book.restore(index);
        }
        assert_eq!(book.source(), SOURCE);
    }

    #[test]
    fn new_rules_and_copies_stand_apart_and_vanish_without_a_trace() {
        let mut book = book();
        let copy = book.copy(1);
        assert_eq!(book.entries()[copy].rule.name, "second_2");
        assert!(book.entries()[copy].written().contains("// inside"));
        let new = book.add("my group");
        assert_eq!(book.entries()[new].rule.name, "new_rule");
        let source = book.source();
        assert!(source.contains("$b\n}\n\nrule second_2 {"), "{source}");
        assert!(
            source.contains("file.read }\n\nrule new_rule {"),
            "{source}"
        );
        assert!(source.ends_with("$text\n}\n// The end.\n"), "{source}");
        assert_eq!(book.changes(), 2);
        assert!(book.delete(new) && book.delete(copy));
        assert_eq!(book.source(), SOURCE);
    }

    #[test]
    fn other_rules_are_added_once_and_renamed_when_the_name_is_taken() {
        let mut book = book();
        assert_eq!(book.merge(&reading()).unwrap(), 0);
        assert!(!book.is_changed());
        let mut rule = book.entries()[1].rule.clone();
        rule.points = 0;
        book.change(1, rule);
        assert_eq!(book.merge(&reading()).unwrap(), 1);
        let added = &book.entries()[3];
        assert_eq!(
            (added.rule.name.as_str(), added.rule.points),
            ("second_2", 4)
        );
        assert!(
            book.source().contains(
                "file.read }\n\n// About second.\n/* Two\n\n   parts. */\nrule second_2 {"
            )
        );
        book.replace(&reading()).unwrap();
        assert_eq!(book.source(), SOURCE);
        let mut broken = reading();
        broken.problem = Some(Problem {
            line: 3,
            column: 1,
            what: "no".into(),
        });
        assert_eq!(book.replace(&broken).unwrap_err(), "Line 3: no.");
        assert!(book.merge(&broken).is_err());
        assert_eq!(book.source(), SOURCE);
        broken = reading();
        broken.rules[1].end = SOURCE.len() + 1;
        assert!(RuleBook::new(broken).is_err());
    }

    #[test]
    fn a_problem_is_found_in_its_rule() {
        let mut book = book();
        let problem = |line, column| Problem {
            line,
            column,
            what: "x".into(),
        };
        let line = 1 + SOURCE[..SOURCE.find("$a or").unwrap()]
            .matches('\n')
            .count();
        assert_eq!(book.rule_at(&problem(line, 9)), Some(1));
        assert_eq!(book.rule_at(&problem(2, 6)), Some(0));
        assert_eq!(book.rule_at(&problem(1, 1)), Some(0));
        let mut stray = reading();
        stray.problem = Some(problem(1, 1));
        assert_eq!(book.mistake(&stray), Some((0, problem(1, 1))));
        assert_eq!(book.line_of(0), 2);
        assert!(book.mistake(&reading()).is_none());
        let mut early = reading();
        early.rules[1].end -= 3;
        let (index, found) = book.mistake(&early).unwrap();
        assert_eq!((index, found.line), (1, book.line_of(1)));
        early.rules.pop();
        early.rules[1].end += 3;
        assert_eq!(book.mistake(&early).unwrap().0, 2);
        book.delete(2);
        assert!(book.mistake(&early).is_none());
    }

    #[test]
    fn texts_mean_what_was_typed() {
        let mut text = RuleText {
            name: "$a".into(),
            value: "C:\\new \"x\"".into(),
            ..Default::default()
        };
        assert_eq!(text.source(), "$a = \"C:\\\\new \\\"x\\\"\"");
        text.set_kind(TextKind::Codes);
        assert_eq!(text.value, "C:\\\\new \"x\"");
        assert_eq!(text.source(), "$a = \"C:\\\\new \\\"x\\\"\"");
        text.set_kind(TextKind::Plain);
        assert_eq!(text.value, "C:\\new \"x\"");
        text.kind = TextKind::Codes;
        text.value = "a\\n\\\"b\"".into();
        text.nocase = true;
        assert_eq!(text.source(), "$a = \"a\\n\\\"b\\\"\" nocase");
        text.set_kind(TextKind::Plain);
        assert_eq!(text.value, "a\\n\\\"b\"");
        text.kind = TextKind::Pattern;
        text.value = "https://x[/\"]y\\/z".into();
        text.place = Place::Names;
        assert_eq!(text.source(), "$a = /https:\\/\\/x[/\"]y\\/z/i in names");
        assert_eq!(plain("a\\x41"), None);
        assert_eq!(plain("a\\"), None);
    }

    #[test]
    fn conditions_are_put_together_from_words() {
        assert_eq!(insertion("", "", "env.all", true), "env.all ");
        assert_eq!(insertion("env.all", "", "$a", true), " and $a ");
        assert_eq!(insertion("env.all -> ", "", "web.send", true), "web.send ");
        assert_eq!(insertion("not ", "", "$a", true), "$a ");
        assert_eq!(insertion("(", ")", "$a", true), "$a");
        assert_eq!(insertion("$band", " or x", "$a", true), " and $a");
        assert_eq!(insertion("env.all", "", "->", false), " -> ");
        assert_eq!(insertion("env.all", "", "(", true), " and (");
        assert_eq!(insertion("(env.all", "", ")", false), ") ");
        assert_eq!(
            rename_text("$a and ($ab or $a) or 1 of ($a*, $a)", "a", "new"),
            "$new and ($ab or $new) or 1 of ($a*, $new)"
        );
        assert_eq!(rename_text("$ or $b", "", "c"), "$c or $b");
        let found = actions_in("env.all -> web.send or not env.all and none.such");
        let names: Vec<&str> = found.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, ["env.all", "web.send"]);
    }

    #[test]
    fn windows_line_ends_stay() {
        let mut old = reading();
        old.source = "rule a { condition: hook }\r\n".into();
        old.rules.truncate(1);
        old.rules[0].start = 0;
        old.rules[0].end = 26;
        old.rules[0].condition = "hook".into();
        let mut book = RuleBook::new(old).unwrap();
        book.add("x");
        assert!(!book.source().replace("\r\n", "").contains('\n'));
        assert_eq!(book.changes(), 1);
    }
}
