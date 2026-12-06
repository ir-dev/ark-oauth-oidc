//! Ark Support: the lexicon of known issues, and the matcher over it.
//!
//! Paste what was seen (an error message, a URL from the address bar, a log line, a response body)
//! and get the known issues it fits, each with its cause, a way to confirm it and the fix:
//!
//! ```
//! use ark_oauth_client::support;
//!
//! let report = support::diagnose(
//!     "https://app.example.com/signin-oidc?code=abc&state=def&iss=https%3A%2F%2Fidp.example.com%2Fmy_idp",
//!     Some(403),
//!     Some(support::LIBRARY),
//!     None,
//! );
//! println!("{}", support::format_report(&report, Some(support::LIBRARY)));
//! ```
//!
//! The lexicon (`lexicon.json`, beside this file) is the same file in the identity server and in
//! every client library, and the matcher follows the same rules in each
//! (`agents/agent-002-support/MATCHING.md` in the repository), so the same text gives the same
//! answer whichever of them is asked. Nothing here reads configuration, the network or the clock,
//! and there is no regular expression and no model in it.
//!
//! The report serialises with the field names every implementation uses (`lexicon_version`,
//! `matches`, `looks_like`, …), since it is JSON that people and agents pass between tools.

mod matcher;

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The name this crate goes by in the lexicon: pass it as `library` to see only what can show in
/// a Rust application, and this crate's setting beside each fix.
pub const LIBRARY: &str = "rust";

/// How many matches [`diagnose`] returns when the caller names no number.
pub const DEFAULT_MAX: usize = 5;

const LEXICON_JSON: &str = include_str!("lexicon.json");

/// One known issue: how to recognise it, confirm it and fix it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArkSupportSkill {
    /// Stable: quoted in logs, error hints and conversations, never renamed.
    pub id: String,
    pub title: String,
    pub area: String,
    /// Where the issue can show. `*` is every library and the server.
    pub libraries: Vec<String>,
    /// Where the fix is made: `client`, `server` or `hosting`.
    pub side: String,
    pub severity: String,
    /// What it is usually taken for.
    pub looks_like: String,
    pub symptoms: Vec<String>,
    pub signals: Vec<ArkSupportSignal>,
    pub cause: String,
    pub confirm: Vec<ArkSupportStep>,
    /// The automated check that settles it, where one exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe: Option<String>,
    pub fix: Vec<ArkSupportFix>,
    pub avoid: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub standards: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub docs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<String>,
    /// Whatever a later lexicon says about a skill that this version of the crate has no field
    /// for, kept so that [`skills`] returns each one as the lexicon has it.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// What matches an observation to a skill.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArkSupportSignal {
    /// Every term occurs in the observation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all: Option<Vec<String>>,
    /// At least one term occurs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub any: Option<Vec<String>>,
    /// No term occurs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub none: Option<Vec<String>>,
    /// The HTTP status of the observation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<i64>,
    /// How much this signal alone says; 5 where it names none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<i64>,
}

/// One step that confirms a skill is the cause.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArkSupportStep {
    #[serde(rename = "do")]
    pub do_: String,
    /// A command or request, with `{placeholders}`. Read-only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expect: Option<String>,
}

/// One way to fix a skill's cause, and who makes it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArkSupportFix {
    /// `developer` (of the application), `operator` (of the identity server) or `hosting`.
    pub who: String,
    #[serde(rename = "do")]
    pub do_: String,
    /// The setting or call, per library.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<BTreeMap<String, String>>,
}

/// A skill that matched an observation.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArkSupportMatch {
    pub id: String,
    pub title: String,
    /// `high`, `medium` or `low`.
    pub confidence: String,
    pub score: i64,
    pub area: String,
    pub side: String,
    pub severity: String,
    pub looks_like: String,
    pub cause: String,
    pub confirm: Vec<ArkSupportStep>,
    pub probe: Option<String>,
    pub fix: Vec<ArkSupportFix>,
    pub avoid: Vec<String>,
    pub standards: Vec<String>,
    pub docs: Vec<String>,
}

/// What [`diagnose`] returns. `matches` is empty when nothing matched: it never guesses.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArkSupportReport {
    pub lexicon_version: i64,
    pub matches: Vec<ArkSupportMatch>,
}

struct Lexicon {
    version: i64,
    updated: String,
    skills: Vec<ArkSupportSkill>,
}

impl Lexicon {
    /// Read leniently, as the provider's metadata is: a hint must never become a failure of its
    /// own, so a file that cannot be read is an empty lexicon, and a skill that cannot be read is
    /// left out rather than taking the others with it.
    fn parse(json: &str) -> Self {
        let raw: Value = serde_json::from_str(json).unwrap_or(Value::Null);
        Self {
            version: raw.get("version").and_then(Value::as_i64).unwrap_or(0),
            updated: raw
                .get("updated")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            skills: raw
                .get("skills")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| serde_json::from_value(item.clone()).ok())
                        .collect()
                })
                .unwrap_or_default(),
        }
    }
}

static LEXICON: LazyLock<Lexicon> = LazyLock::new(|| Lexicon::parse(LEXICON_JSON));

/// The lexicon as shipped, for a caller that wants the file itself.
pub fn lexicon_json() -> &'static str {
    LEXICON_JSON
}

/// The lexicon's `version`: raised when the shape of the file changes, not when a skill is added.
pub fn lexicon_version() -> i64 {
    LEXICON.version
}

/// The day the lexicon was last added to, `YYYY-MM-DD`.
pub fn lexicon_updated() -> &'static str {
    &LEXICON.updated
}

/// Every skill, as in the lexicon.
pub fn skills() -> &'static [ArkSupportSkill] {
    &LEXICON.skills
}

/// One skill by its id, or `None`.
pub fn skill(id: &str) -> Option<&'static ArkSupportSkill> {
    LEXICON.skills.iter().find(|skill| skill.id == id)
}

/// Matches what was observed against the lexicon.
///
/// `text` is anything seen: an error message, a URL, a log line, a response body, or several
/// pasted together. `status` is the HTTP status, when known. `library` is where it was seen
/// (`server`, `dotnet`, `python`, `node`, `browser` or `rust`): a skill that cannot show there is
/// left out. It is not assumed to be this crate, because what is pasted may come from anywhere;
/// pass [`LIBRARY`] for an observation of a Rust application. `max` is how many matches to return
/// at most, [`DEFAULT_MAX`] when `None`.
pub fn diagnose(
    text: &str,
    status: Option<u16>,
    library: Option<&str>,
    max: Option<usize>,
) -> ArkSupportReport {
    diagnose_skills(skills(), text, status, library, max)
}

/// [`diagnose`] over a list of skills of the caller's own, by the same rules: for an application
/// that keeps known issues of its own in the lexicon's shape.
pub fn diagnose_skills(
    skills: &[ArkSupportSkill],
    text: &str,
    status: Option<u16>,
    library: Option<&str>,
    max: Option<usize>,
) -> ArkSupportReport {
    ArkSupportReport {
        lexicon_version: lexicon_version(),
        matches: matcher::matches(skills, text, status, library, max.unwrap_or(DEFAULT_MAX)),
    }
}

/// A report as text for a person. With a library named, each fix shows that library's setting
/// (and the server's); otherwise every library's.
pub fn format_report(report: &ArkSupportReport, library: Option<&str>) -> String {
    if report.matches.is_empty() {
        return "No known issue matched. Add what the page or the log said word for word, the \
                address in the address bar and the HTTP status; ark_oauth_client::support::skills() \
                lists everything that is known."
            .into();
    }
    let library = matcher::normalize_library(library);
    let mut text = String::new();
    for (index, found) in report.matches.iter().enumerate() {
        if index > 0 {
            text.push('\n');
        }
        text.push_str(&format!(
            "{}. {} [{}] ({})\n",
            index + 1,
            found.title,
            found.confidence,
            found.id
        ));
        text.push_str(&format!("   Looks like: {}\n", found.looks_like));
        text.push_str(&format!("   Cause: {}\n", found.cause));
        for step in &found.confirm {
            text.push_str(&format!("   Confirm: {}", step.do_));
            if let Some(run) = step.run.as_deref().filter(|r| !r.is_empty()) {
                text.push_str(&format!(" Run: {run}"));
            }
            if let Some(expect) = step.expect.as_deref().filter(|e| !e.is_empty()) {
                text.push_str(&format!(" Expect: {expect}"));
            }
            text.push('\n');
        }
        for fix in &found.fix {
            text.push_str(&format!("   Fix ({}): {}\n", fix.who, fix.do_));
            // A BTreeMap, so the settings come out in the order of their names, as everywhere.
            for (name, value) in fix.settings.iter().flatten() {
                if library.is_none()
                    || library.as_deref() == Some(name.as_str())
                    || name == "server"
                {
                    text.push_str(&format!("      {name}: {value}\n"));
                }
            }
        }
        for avoid in &found.avoid {
            text.push_str(&format!("   Avoid: {avoid}\n"));
        }
        if !found.docs.is_empty() {
            text.push_str(&format!("   Docs: {}\n", found.docs.join(", ")));
        }
    }
    text.trim_end().to_string()
}

/// The known issue a failure of this crate's own is, when the lexicon recognises its text with
/// `high` confidence; `None` otherwise. Behind [`crate::ArkError::support`].
pub(crate) fn recognise(text: &str, status: Option<u16>) -> Option<ArkSupportMatch> {
    diagnose(text, status, Some(LIBRARY), Some(1))
        .matches
        .into_iter()
        .next()
        .filter(|found| found.confidence == "high")
}

/// The one line this crate logs, at warning level, beside a failure the lexicon recognises:
/// `ark-support: <id>: <title>.` — [`skill`] with that id is the whole of it.
pub fn hint_line(found: &ArkSupportMatch) -> String {
    format!("ark-support: {}: {}.", found.id, found.title)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_lexicon_is_read_whole() {
        let raw: Value = serde_json::from_str(lexicon_json()).expect("the lexicon is JSON");
        let listed = raw["skills"].as_array().expect("skills");
        assert!(!listed.is_empty());
        assert_eq!(
            skills().len(),
            listed.len(),
            "a skill in the file was not read"
        );
        assert_eq!(Some(lexicon_version()), raw["version"].as_i64());
        assert_eq!(Some(lexicon_updated()), raw["updated"].as_str());
        assert!(lexicon_version() >= 1);
    }

    #[test]
    fn a_skill_comes_back_as_the_lexicon_has_it() {
        // Nulls aside (an absent `probe` and a null one are the same thing), nothing of a skill is
        // lost or renamed on the way through this crate's types.
        fn without_nulls(value: &Value) -> Value {
            match value {
                Value::Object(map) => Value::Object(
                    map.iter()
                        .filter(|(_, v)| !v.is_null())
                        .map(|(k, v)| (k.clone(), without_nulls(v)))
                        .collect(),
                ),
                Value::Array(items) => Value::Array(items.iter().map(without_nulls).collect()),
                other => other.clone(),
            }
        }
        let raw: Value = serde_json::from_str(lexicon_json()).unwrap();
        for (listed, read) in raw["skills"].as_array().unwrap().iter().zip(skills()) {
            assert_eq!(
                serde_json::to_value(read).unwrap(),
                without_nulls(listed),
                "skill {}",
                read.id
            );
            assert_eq!(skill(&read.id), Some(read));
        }
        assert_eq!(skill("no-such-skill"), None);
    }

    #[test]
    fn a_lexicon_that_cannot_be_read_is_empty_and_one_bad_skill_is_left_out() {
        let broken = Lexicon::parse("not json");
        assert_eq!((broken.version, broken.skills.len()), (0, 0));
        let partly = Lexicon::parse(
            r#"{"version": 3, "updated": "2026-01-01", "skills": [
                {"id": "good", "signals": [{"all": ["xy"]}], "later_field": {"a": 1}},
                {"id": "bad", "signals": "not a list"}
            ]}"#,
        );
        assert_eq!(partly.version, 3);
        assert_eq!(partly.skills.len(), 1);
        assert_eq!(partly.skills[0].id, "good");
        assert!(partly.skills[0].extra.contains_key("later_field"));
    }
}
