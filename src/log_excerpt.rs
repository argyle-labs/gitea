//! Turns a raw Gitea Actions job log into the lines that explain a failure.
//!
//! A log line is cleaned (runner timestamp and ANSI escapes removed), then
//! matched against [`RULES`] in order. A match opens a block: some lines of
//! lead-in before it, then the match and its [`Extent`]. `##[error]` /
//! `::error::` blocks are kept only when no tool-specific rule matched, since
//! they usually just say the step exited non-zero. Every emitted line is
//! scrubbed, `op://` references included.

use plugin_toolkit::Scrubber;
use plugin_toolkit::prelude::*;

pub const MAX_BLOCKS: usize = 8;
pub const MAX_BLOCK_LINES: usize = 16;
pub const MAX_EXCERPT_CHARS: usize = 4096;
pub const DEFAULT_PAGE_LINES: usize = 500;
pub const MAX_PAGE_LINES: usize = 2000;
const MAX_LINE_CHARS: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum ErrorKind {
    /// rustc or clippy diagnostic.
    Compiler,
    CargoDeny,
    OrcaLint,
    Test,
    Npm,
    /// A `git diff` hunk from a generated-file drift check.
    Drift,
    /// The runner's own `##[error]` / `::error::` annotation.
    Actions,
}

#[derive(Debug, Clone, Copy)]
enum Trigger {
    Prefix(&'static str),
    Contains(&'static str),
    ContainsAll(&'static [&'static str]),
}

impl Trigger {
    fn matches(self, line: &str) -> bool {
        match self {
            Self::Prefix(p) => line.starts_with(p),
            Self::Contains(s) => line.contains(s),
            Self::ContainsAll(all) => all.iter().all(|s| line.contains(s)),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Extent {
    Line,
    Lines(usize),
    UntilBlank,
}

#[derive(Debug, Clone, Copy)]
struct Rule {
    /// `None` marks a line that looks like an error but only summarises
    /// others, so it is never a block of its own.
    kind: Option<ErrorKind>,
    trigger: Trigger,
    before: usize,
    extent: Extent,
}

const fn rule(kind: ErrorKind, trigger: Trigger, before: usize, extent: Extent) -> Rule {
    Rule {
        kind: Some(kind),
        trigger,
        before,
        extent,
    }
}

const fn noise(trigger: Trigger) -> Rule {
    Rule {
        kind: None,
        trigger,
        before: 0,
        extent: Extent::Line,
    }
}

/// Matched against the cleaned line with leading whitespace removed; the
/// first matching rule wins.
const RULES: &[Rule] = &[
    noise(Trigger::Prefix("error: could not compile")),
    noise(Trigger::Prefix("error: aborting due to")),
    rule(
        ErrorKind::CargoDeny,
        Trigger::ContainsAll(&["advisories ", "bans ", "FAILED"]),
        0,
        Extent::Line,
    ),
    rule(
        ErrorKind::Compiler,
        Trigger::Prefix("error[E"),
        0,
        Extent::UntilBlank,
    ),
    rule(
        ErrorKind::CargoDeny,
        Trigger::Prefix("error["),
        0,
        Extent::UntilBlank,
    ),
    rule(
        ErrorKind::Compiler,
        Trigger::Prefix("error: "),
        0,
        Extent::UntilBlank,
    ),
    rule(
        ErrorKind::Compiler,
        Trigger::Contains(": error["),
        0,
        Extent::Line,
    ),
    rule(
        ErrorKind::OrcaLint,
        Trigger::Prefix("orca-lint: failed:"),
        6,
        Extent::Line,
    ),
    rule(
        ErrorKind::Test,
        Trigger::Contains("panicked at"),
        0,
        Extent::Lines(2),
    ),
    rule(ErrorKind::Test, Trigger::Prefix("FAIL ["), 0, Extent::Line),
    rule(
        ErrorKind::Test,
        Trigger::Contains(" ... FAILED"),
        0,
        Extent::Line,
    ),
    rule(
        ErrorKind::Npm,
        Trigger::ContainsAll(&["Lifecycle script", "failed"]),
        2,
        Extent::Line,
    ),
    rule(
        ErrorKind::Drift,
        Trigger::Prefix("diff --git"),
        0,
        Extent::UntilBlank,
    ),
    rule(
        ErrorKind::Actions,
        Trigger::Prefix("##[error]"),
        3,
        Extent::Line,
    ),
    rule(
        ErrorKind::Actions,
        Trigger::Prefix("::error::"),
        0,
        Extent::Line,
    ),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ErrorExcerpt {
    pub kind: ErrorKind,
    /// 1-based line in the job log where the error was matched.
    pub line: usize,
    pub text: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Extracted {
    pub errors: Vec<ErrorExcerpt>,
    /// More errors matched than the excerpt holds.
    pub truncated: bool,
}

impl Extracted {
    /// The first line of the first error, for a one-line cause.
    pub fn cause(&self) -> Option<&str> {
        self.errors
            .first()
            .and_then(|e| e.text.lines().find(|l| !l.trim().is_empty()))
    }
}

fn strip_timestamp(line: &str) -> &str {
    let b = line.as_bytes();
    let stamped = b.len() > 20
        && b.get(4) == Some(&b'-')
        && b.get(10) == Some(&b'T')
        && b.iter().take(4).all(u8::is_ascii_digit);
    if !stamped {
        return line;
    }
    match line.find("Z ") {
        Some(i) if i < 40 => line.get(i + 2..).unwrap_or_default(),
        _ => line,
    }
}

fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        if chars.next() == Some('[') {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        }
    }
    out
}

/// A log line without its runner timestamp and terminal colouring.
pub fn clean_line(line: &str) -> String {
    strip_ansi(strip_timestamp(line.trim_end_matches('\r')))
}

fn rule_for(line: &str) -> Option<&'static Rule> {
    let line = line.trim_start();
    RULES.iter().find(|r| r.trigger.matches(line))
}

/// The longest lead-in any rule in [`RULES`] asks for.
const MAX_BEFORE: usize = 6;

/// The core scrubber plus 1Password `op://` references, which name where a
/// secret is kept.
pub struct LogScrubber(Scrubber);

impl LogScrubber {
    pub fn new(secrets: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self(Scrubber::new(secrets))
    }

    pub fn scrub(&self, text: &str) -> String {
        redact_op_refs(&self.0.scrub(text))
    }
}

fn redact_op_refs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("op://") {
        out.push_str(rest.get(..at).unwrap_or_default());
        out.push_str(plugin_toolkit::scrub::REDACTED);
        let reference = rest.get(at..).unwrap_or_default();
        let end = reference
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`'))
            .unwrap_or(reference.len());
        rest = reference.get(end..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

struct Open {
    kind: ErrorKind,
    line: usize,
    extent: Extent,
    lines: Vec<String>,
    /// Lines from the match on, excluding the lead-in.
    taken: usize,
}

impl Open {
    fn takes(&self, line: &str) -> bool {
        self.taken < MAX_BLOCK_LINES
            && match self.extent {
                Extent::Line => false,
                Extent::Lines(n) => self.taken < n,
                Extent::UntilBlank => !line.trim().is_empty(),
            }
    }

    fn into_excerpt(self, scrubber: &LogScrubber) -> ErrorExcerpt {
        ErrorExcerpt {
            kind: self.kind,
            line: self.line,
            text: scrubber.scrub(self.lines.join("\n").trim_end()),
        }
    }
}

/// The error blocks of a job log, bounded by [`MAX_BLOCKS`] and
/// [`MAX_EXCERPT_CHARS`], each scrubbed. Reads the log one line at a time,
/// holding only the lead-in window and the open block.
pub fn extract(log: &str, scrubber: &LogScrubber) -> Extracted {
    let mut recent: std::collections::VecDeque<String> =
        std::collections::VecDeque::with_capacity(MAX_BEFORE);
    let mut open: Option<Open> = None;
    let mut specific = Vec::new();
    let mut annotations = Vec::new();
    let mut close = |block: Open, specific: &mut Vec<ErrorExcerpt>| {
        if block.kind == ErrorKind::Actions {
            if annotations.len() <= MAX_BLOCKS {
                annotations.push(block.into_excerpt(scrubber));
            }
        } else {
            specific.push(block.into_excerpt(scrubber));
        }
    };
    for (i, raw) in log.lines().enumerate() {
        if specific.len() > MAX_BLOCKS {
            break;
        }
        let line = clean_line(raw);
        if let Some(block) = open.as_mut() {
            if block.takes(&line) {
                block.lines.push(line);
                block.taken += 1;
                continue;
            }
            if let Some(done) = open.take() {
                close(done, &mut specific);
            }
        }
        match rule_for(&line).and_then(|r| r.kind.map(|k| (r, k))) {
            Some((rule, kind)) => {
                let skip = recent.len().saturating_sub(rule.before);
                let mut lines: Vec<String> = recent.drain(..).skip(skip).collect();
                lines.push(line);
                open = Some(Open {
                    kind,
                    line: i + 1,
                    extent: rule.extent,
                    lines,
                    taken: 1,
                });
            }
            None => {
                if recent.len() == MAX_BEFORE {
                    recent.pop_front();
                }
                recent.push_back(line);
            }
        }
    }
    if let Some(done) = open {
        close(done, &mut specific);
    }
    let found = if specific.is_empty() {
        annotations
    } else {
        specific
    };
    let mut out = Extracted::default();
    let mut chars = 0;
    for e in found {
        let len = e.text.chars().count();
        if out.errors.len() >= MAX_BLOCKS
            || (!out.errors.is_empty() && chars + len > MAX_EXCERPT_CHARS)
        {
            out.truncated = true;
            break;
        }
        if out.errors.iter().any(|seen| seen.text == e.text) {
            continue;
        }
        chars += len;
        out.errors
            .push(match e.text.char_indices().nth(MAX_EXCERPT_CHARS) {
                Some((cut, _)) => ErrorExcerpt {
                    text: e.text.get(..cut).unwrap_or_default().to_owned(),
                    ..e
                },
                None => e,
            });
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LogPage {
    pub total_lines: usize,
    /// 0-based index of the first returned line.
    pub offset: usize,
    pub lines: Vec<String>,
    /// Offset of the next page; absent on the last one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
}

/// One page of the cleaned, scrubbed log. `limit` is clamped to
/// 1..=[`MAX_PAGE_LINES`] and each line to a fixed length; only the page's
/// lines are cleaned.
pub fn page(log: &str, offset: usize, limit: Option<usize>, scrubber: &LogScrubber) -> LogPage {
    let limit = limit.unwrap_or(DEFAULT_PAGE_LINES).clamp(1, MAX_PAGE_LINES);
    let total_lines = log.lines().count();
    let lines = log
        .lines()
        .skip(offset)
        .take(limit)
        .map(|l| {
            let clean = clean_line(l);
            let bounded = match clean.char_indices().nth(MAX_LINE_CHARS) {
                Some((cut, _)) => clean.get(..cut).unwrap_or_default(),
                None => &clean,
            };
            scrubber.scrub(bounded)
        })
        .collect();
    let end = offset.saturating_add(limit);
    LogPage {
        total_lines,
        offset,
        lines,
        next_offset: (end < total_lines).then_some(end),
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        let path = format!(
            "{}/tests/fixtures/ci_logs/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    fn none() -> LogScrubber {
        LogScrubber::new(Vec::<String>::new())
    }

    fn kinds(x: &Extracted) -> Vec<ErrorKind> {
        x.errors.iter().map(|e| e.kind).collect()
    }

    #[test]
    fn lines_lose_timestamps_and_colour() {
        assert_eq!(
            clean_line("2026-12-23T15:47:33.3318650Z \u{1b}[31;1m  FAIL\u{1b}[0m [ 0.1s]\r"),
            "  FAIL [ 0.1s]"
        );
        assert_eq!(clean_line("plain line"), "plain line");
        assert_eq!(clean_line("2026 is a year"), "2026 is a year");
    }

    #[test]
    fn rustc_error_keeps_its_location_and_drops_the_summary() {
        let x = extract(&fixture("rustc.log"), &none());
        assert_eq!(kinds(&x), [ErrorKind::Compiler]);
        let text = &x.errors[0].text;
        assert!(text.starts_with("error[E0425]: cannot find function `register_bridged`"));
        assert!(text.contains("--> projects/plugin-toolkit/src/backend_def.rs:925:9"));
        assert!(!text.contains("Compiling orca-system"));
        assert_eq!(
            x.cause(),
            Some("error[E0425]: cannot find function `register_bridged` in this scope")
        );
    }

    #[test]
    fn clippy_errors_are_found_and_could_not_compile_is_noise() {
        let x = extract(&fixture("clippy.log"), &none());
        assert_eq!(kinds(&x), [ErrorKind::Compiler, ErrorKind::Compiler]);
        assert!(
            x.errors[0]
                .text
                .starts_with("error: multiple versions for dependency `hashbrown`")
        );
        assert!(
            x.errors[0]
                .text
                .contains("= note: `-D clippy::multiple-crate-versions`")
        );
        assert!(x.errors[1].text.contains("`syn`"));
        assert!(
            x.errors
                .iter()
                .all(|e| !e.text.contains("could not compile"))
        );
    }

    #[test]
    fn nextest_failure_reports_the_test_and_its_panic() {
        let x = extract(&fixture("nextest_panic.log"), &none());
        assert!(kinds(&x).iter().all(|k| *k == ErrorKind::Test));
        assert!(x.errors[0].text.contains("FAIL [   0.107s]"));
        let panic = x
            .errors
            .iter()
            .find(|e| e.text.contains("panicked at"))
            .unwrap();
        assert!(panic.text.contains("projects/files/src/lib.rs:551:66"));
        assert!(panic.text.contains("is key material"));
    }

    #[test]
    fn orca_lint_failure_keeps_the_lead_in() {
        let x = extract(&fixture("orca_lint.log"), &none());
        let lint = x
            .errors
            .iter()
            .find(|e| e.kind == ErrorKind::OrcaLint)
            .unwrap();
        assert!(lint.text.ends_with(
            "orca-lint: failed: comments eslint-config:lint npm ci:projects/eslint-config eslint:projects/eslint-config tsc:projects/eslint-config"
        ));
        assert_eq!(lint.text.lines().count(), 7);
    }

    #[test]
    fn runner_annotation_is_used_only_when_nothing_specific_matched() {
        let x = extract(&fixture("shared_types.log"), &none());
        assert_eq!(kinds(&x), [ErrorKind::Actions]);
        assert!(x.errors[0].text.contains(
            "shared-types: type defined in more than one crate: Snapshot: orca-config-source orca-utils"
        ));
        let deny = extract(&fixture("deny_failed.log"), &none());
        assert!(!kinds(&deny).contains(&ErrorKind::Actions));
    }

    #[test]
    fn cargo_deny_block_and_failed_summary_are_found_but_ok_is_not() {
        let x = extract(&fixture("deny_failed.log"), &none());
        assert_eq!(kinds(&x), [ErrorKind::CargoDeny, ErrorKind::CargoDeny]);
        assert!(
            x.errors[0]
                .text
                .starts_with("error[vulnerability]: Use-after-free")
        );
        assert!(x.errors[0].text.contains("RUSTSEC-2026-0001"));
        assert_eq!(
            x.errors[1].text,
            "advisories FAILED, bans ok, licenses ok, sources ok"
        );
        assert!(extract(&fixture("deny_ok.log"), &none()).errors.is_empty());
    }

    #[test]
    fn npm_lifecycle_failure_keeps_the_tool_output_before_it() {
        let x = extract(&fixture("npm_lifecycle.log"), &none());
        assert_eq!(kinds(&x), [ErrorKind::Npm]);
        assert!(x.errors[0].text.contains("\"Panel\" is not exported"));
        assert!(
            x.errors[0]
                .text
                .ends_with("Lifecycle script `build` failed with error:")
        );
    }

    #[test]
    fn drift_hunk_is_extracted_whole() {
        let x = extract(&fixture("drift.log"), &none());
        assert_eq!(kinds(&x), [ErrorKind::Drift]);
        assert!(
            x.errors[0]
                .text
                .starts_with("diff --git a/assets/openapi.json")
        );
        assert!(x.errors[0].text.contains("+    \"x-new\": true,"));
    }

    #[test]
    fn excerpts_are_scrubbed_and_bounded() {
        let secret = "hunter2-very-secret-token-value";
        let log = (0..MAX_BLOCKS + 3)
            .map(|i| format!("error: auth {i} failed with {secret}\n\n"))
            .collect::<String>();
        let x = extract(&log, &LogScrubber::new([secret]));
        assert_eq!(x.errors.len(), MAX_BLOCKS);
        assert!(x.truncated);
        assert!(x.errors.iter().all(|e| !e.text.contains(secret)));
    }

    const ENV_SECRETS: [&str; 3] = [
        "gta4f9c2e8b1d7a6035e9c1b2a3d4e5f607",
        "Sup3rS3cretPassw0rd42",
        "op://vault/item/private-key",
    ];

    #[test]
    fn env_dump_is_scrubbed_in_excerpts_and_pages() {
        let log = fixture("env_dump.log");
        let x = extract(&log, &none());
        let text = &x.errors[0].text;
        assert!(text.contains("SIGNING_KEY="));
        let paged = page(&log, 0, None, &none()).lines.join("\n");
        assert!(paged.contains("REGION=garage"));
        for secret in ENV_SECRETS {
            assert!(!text.contains(secret), "{secret} in excerpt: {text}");
            assert!(!paged.contains(secret), "{secret} in page: {paged}");
        }
    }

    #[test]
    fn op_references_are_redacted() {
        assert_eq!(
            redact_op_refs("key \"op://v/i/f\" and op://a/b end"),
            "key \"***\" and *** end"
        );
        assert_eq!(redact_op_refs("nothing here"), "nothing here");
    }

    #[test]
    fn pages_walk_the_log_and_scrub() {
        let log = (0..5)
            .map(|i| format!("2026-12-20T10:00:00.0000000Z line {i} tok-abcdefghijklmnop\n"))
            .collect::<String>();
        let s = LogScrubber::new(["tok-abcdefghijklmnop"]);
        let first = page(&log, 0, Some(2), &s);
        assert_eq!(first.total_lines, 5);
        assert_eq!(first.next_offset, Some(2));
        assert!(first.lines[0].starts_with("line 0 "));
        assert!(!first.lines[0].contains("tok-abcdefghijklmnop"));
        let last = page(&log, 4, Some(2), &s);
        assert_eq!(last.lines.len(), 1);
        assert_eq!(last.next_offset, None);
    }
}
