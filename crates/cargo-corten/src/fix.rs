//! `cargo corten fix`: the rewrites that need no decision from the author.
//!
//! A lint qualifies only when its fix keeps the program's meaning **and**
//! leaves no question the profile exists to ask ([`FIXABLE`]). A narrowing
//! cast (`try_from`) and unchecked arithmetic (`checked_add`) return a
//! `Result` or an `Option`: what happens on overflow is the author's choice,
//! so they are not rewritten. Clippy's fix for `precedence` keeps the meaning
//! but adds the parentheses that silence CWE-783 without anyone reading the
//! expression, so it is left out too.
//!
//! The compiler's messages are read from cargo's standard output, and a
//! procedural macro can print there too (measured 2026-12-22): a forged
//! message must not write to the sources the sandbox keeps read-only. So a
//! message is only a location. The replacement is derived again from the
//! source text and used only when the message agrees ([`is_expected`]).

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::json::Json;

/// Casts between numeric types that lose nothing: `x as u64` to
/// `u64::from(x)`.
pub const LOSSLESS_CAST: &str = "clippy::cast_lossless";
/// `dbg!(x)` to `x`.
pub const DBG: &str = "clippy::dbg_macro";

/// The lints whose fix is applied.
pub const FIXABLE: &[&str] = &[LOSSLESS_CAST, DBG];

/// One place a fixable lint flagged, as a compiler message reports it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Flagged {
    /// The file, as rustc names it (relative to the workspace root).
    pub file: String,
    /// First byte of the flagged expression.
    pub start: usize,
    /// One past its last byte.
    pub end: usize,
    /// The lint, one of [`FIXABLE`].
    pub lint: &'static str,
    /// The replacement, when the compiler marks it machine-applicable and it
    /// is not inside a macro expansion.
    pub suggestion: Option<String>,
}

/// One replacement in one file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Edit {
    /// The file to change.
    pub file: PathBuf,
    /// First byte replaced.
    pub start: usize,
    /// One past the last byte replaced.
    pub end: usize,
    /// The text that replaces it.
    pub replacement: String,
}

/// The flagged place in one line of `cargo --message-format=json` output, if
/// it is a fixable lint's message about a package in `members`.
#[must_use]
pub fn flagged_in(message: &Json, members: &BTreeSet<&str>) -> Option<Flagged> {
    let package = message.get("package_id")?.as_str()?;
    if !members.contains(package) {
        return None;
    }
    let diagnostic = message.get("message")?;
    let code = diagnostic.get("code")?.get("code")?.as_str()?;
    let lint = FIXABLE.iter().copied().find(|l| *l == code)?;
    let primary = diagnostic
        .get("spans")?
        .as_array()?
        .iter()
        .find(|s| s.get("is_primary") == Some(&Json::Bool(true)))?;
    let mut suggestions = diagnostic
        .get("children")?
        .as_array()?
        .iter()
        .filter_map(|c| c.get("spans")?.as_array())
        .flatten()
        .filter(|s| {
            s.get("suggested_replacement")
                .is_some_and(|r| r.as_str().is_some())
        });
    // Exactly one replacement: a multi-part suggestion is not used in part.
    let suggestion = match (suggestions.next(), suggestions.next()) {
        (Some(only), None) if machine_applicable(only) => Some(only),
        _ => None,
    };
    let place = suggestion.unwrap_or(primary);
    Some(Flagged {
        file: place.get("file_name")?.as_str()?.to_owned(),
        start: place.get("byte_start")?.as_usize()?,
        end: place.get("byte_end")?.as_usize()?,
        lint,
        suggestion: suggestion
            .and_then(|s| s.get("suggested_replacement"))
            .and_then(Json::as_str)
            .map(str::to_owned),
    })
}

fn machine_applicable(span: &Json) -> bool {
    span.get("suggestion_applicability").and_then(Json::as_str) == Some("MachineApplicable")
        && span.get("expansion").is_none_or(|e| *e == Json::Null)
}

/// Whether `suggestion` is the rewrite `lint` stands for when applied to
/// `original`, the text in the source file. Anything else is refused, so a
/// forged message cannot insert text of its own.
#[must_use]
pub fn is_expected(lint: &str, original: &str, suggestion: &str) -> bool {
    match lint {
        LOSSLESS_CAST => {
            let Some((value, ty)) = original.rsplit_once(" as ") else {
                return false;
            };
            let (value, ty) = (value.trim(), ty.trim());
            let is_path = !ty.is_empty()
                && ty
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == ':');
            is_path
                && suggestion
                    .strip_prefix(ty)
                    .and_then(|s| s.strip_prefix("::from("))
                    .and_then(|s| s.strip_suffix(')'))
                    .is_some_and(|arg| arg == value || Some(arg) == unwrapped(value))
        }
        DBG => original
            .strip_prefix("dbg!")
            .and_then(unwrapped)
            .is_some_and(|value| suggestion == value || unwrapped(suggestion) == Some(value)),
        _ => false,
    }
}

/// `text` without its outer parentheses.
fn unwrapped(text: &str) -> Option<&str> {
    text.strip_prefix('(')?.strip_suffix(')')
}

/// The edits to make in one pass, without overlaps, and how many wait for
/// the next one. Of two that overlap (`x as u32 as u64`), the outer goes
/// first: it carries the inner expression unchanged, to be flagged again.
#[must_use]
pub fn without_overlaps(edits: BTreeSet<Edit>) -> (Vec<Edit>, usize) {
    let total = edits.len();
    let mut edits: Vec<Edit> = edits.into_iter().collect();
    edits.sort_by(|a, b| {
        (&a.file, a.start, std::cmp::Reverse(a.end)).cmp(&(
            &b.file,
            b.start,
            std::cmp::Reverse(b.end),
        ))
    });
    let mut chosen: Vec<Edit> = Vec::new();
    for edit in edits {
        let clear = chosen
            .last()
            .is_none_or(|last| last.file != edit.file || last.end <= edit.start);
        if clear {
            chosen.push(edit);
        }
    }
    let waiting = total.saturating_sub(chosen.len());
    (chosen, waiting)
}

/// `text` with `edits` applied: ascending, not overlapping, all in this
/// file. `None` when one is out of range or splits a character.
#[must_use]
pub fn apply(text: &str, edits: &[Edit]) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for edit in edits {
        text.get(edit.start..edit.end)?;
        out.push_str(text.get(at..edit.start)?);
        out.push_str(&edit.replacement);
        at = edit.end;
    }
    out.push_str(text.get(at..)?);
    Some(out)
}

/// `text` safe to print on a terminal: control characters, which a source
/// file or a forged message could carry, are escaped (CWE-150).
#[must_use]
pub fn printable(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            let escape = c.is_control() && c != '\n' && c != '\t';
            let escaped = escape.then(|| c.escape_default());
            let plain = (!escape).then_some(c);
            escaped.into_iter().flatten().chain(plain)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEMBER: &str = "path+file:///w#0.0.0";

    fn message(package: &str, code: &str, applicability: &str, expansion: &str) -> Json {
        Json::parse(&format!(
            r#"{{"reason":"compiler-message","package_id":"{package}","message":{{
                "code":{{"code":"{code}"}},
                "spans":[{{"is_primary":true,"file_name":"src/main.rs","byte_start":10,"byte_end":18,"expansion":null}}],
                "children":[{{"spans":[]}},{{"spans":[{{"file_name":"src/main.rs","byte_start":10,"byte_end":18,
                    "suggested_replacement":"u32::from(a)","suggestion_applicability":"{applicability}","expansion":{expansion}}}]}}]}}}}"#
        ))
        .unwrap()
    }

    fn edit(start: usize, end: usize, replacement: &str) -> Edit {
        Edit {
            file: PathBuf::from("a.rs"),
            start,
            end,
            replacement: replacement.to_owned(),
        }
    }

    #[test]
    fn reads_a_machine_applicable_suggestion() {
        let members = BTreeSet::from([MEMBER]);
        let json = message(MEMBER, LOSSLESS_CAST, "MachineApplicable", "null");
        let flagged = flagged_in(&json, &members).unwrap();
        assert_eq!((flagged.start, flagged.end), (10, 18));
        assert_eq!(flagged.suggestion.as_deref(), Some("u32::from(a)"));
    }

    #[test]
    fn a_suggestion_the_compiler_doubts_is_flagged_without_a_fix() {
        let members = BTreeSet::from([MEMBER]);
        for (applicability, expansion) in [("MaybeIncorrect", "null"), ("MachineApplicable", "{}")]
        {
            let json = message(MEMBER, LOSSLESS_CAST, applicability, expansion);
            assert_eq!(flagged_in(&json, &members).unwrap().suggestion, None);
        }
    }

    #[test]
    fn other_lints_and_other_packages_are_ignored() {
        let members = BTreeSet::from([MEMBER]);
        let precedence = message(MEMBER, "clippy::precedence", "MachineApplicable", "null");
        assert_eq!(flagged_in(&precedence, &members), None);
        let dependency = message("dep", LOSSLESS_CAST, "MachineApplicable", "null");
        assert_eq!(flagged_in(&dependency, &members), None);
    }

    #[test]
    fn accepts_the_rewrites_clippy_makes() {
        for (lint, original, suggestion) in [
            (LOSSLESS_CAST, "*x as u32", "u32::from(*x)"),
            (LOSSLESS_CAST, "(a + 1) as u64", "u64::from(a + 1)"),
            (LOSSLESS_CAST, "a as u32 as u64", "u64::from(a as u32)"),
            (DBG, "dbg!(a)", "a"),
            (DBG, "dbg!(a, b)", "(a, b)"),
        ] {
            assert!(is_expected(lint, original, suggestion), "{original}");
        }
    }

    #[test]
    fn refuses_text_a_forged_message_would_insert() {
        for (lint, original, suggestion) in [
            (LOSSLESS_CAST, "a as u32", "u32::from(steal(a))"),
            (LOSSLESS_CAST, "a as u32", "u64::from(a)"),
            (LOSSLESS_CAST, "fn main() {}", "fn main() { evil() }"),
            (LOSSLESS_CAST, "a as u32", ""),
            (DBG, "dbg!(a)", "evil(a)"),
            (DBG, "check(a)", "a"),
            ("clippy::precedence", "a", "a"),
        ] {
            assert!(!is_expected(lint, original, suggestion), "{suggestion}");
        }
    }

    #[test]
    fn overlapping_edits_wait_for_the_next_pass() {
        let outer = edit(0, 15, "u64::from(a as u32)");
        let inner = edit(0, 8, "u32::from(a)");
        let later = edit(20, 21, "b");
        let (chosen, waiting) =
            without_overlaps(BTreeSet::from([inner, later.clone(), outer.clone()]));
        assert_eq!(chosen, [outer, later]);
        assert_eq!(waiting, 1);
    }

    #[test]
    fn applies_edits_by_byte_offset() {
        let text = "let é = a as u16; b as u64";
        let edits = [edit(9, 17, "u16::from(a)"), edit(19, 27, "u64::from(b)")];
        assert_eq!(
            apply(text, &edits).as_deref(),
            Some("let é = u16::from(a); u64::from(b)")
        );
        assert_eq!(apply(text, &[edit(5, 6, "x")]), None, "splits é");
        assert_eq!(apply(text, &[edit(9, 99, "x")]), None, "out of range");
    }

    #[test]
    fn control_characters_are_escaped_for_the_terminal() {
        assert_eq!(printable("a\x1b[2J\u{9b}é\n"), "a\\u{1b}[2J\\u{9b}é\n");
    }
}
