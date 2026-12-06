//! The matching rules, step for step as `MATCHING.md` numbers them. Substring tests only: the same
//! text has to give the same answer in every language, and regular expressions differ between them.

use super::{ArkSupportMatch, ArkSupportSignal, ArkSupportSkill};

/// Steps 1 and 2: the text, a newline, the text with its ASCII percent-escapes decoded; all of it
/// lower-cased.
///
/// Only `%XX` below 0x80 is decoded, each once. A pasted URL then reads `iss=https://…` whether or
/// not the browser showed it escaped, while a malformed escape and the bytes of a non-ASCII
/// character stay exactly as they were pasted. `+` stays `+`.
pub(super) fn haystack(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' && at + 2 < bytes.len() {
            let pair = (hex(bytes[at + 1]), hex(bytes[at + 2]));
            if let (Some(high), Some(low)) = pair {
                let value = high * 16 + low;
                if value < 0x80 {
                    decoded.push(value);
                    at += 3;
                    continue;
                }
            }
        }
        decoded.push(bytes[at]);
        at += 1;
    }
    // Only whole ASCII escapes were replaced, each by one ASCII byte, so this is still UTF-8.
    let decoded = String::from_utf8_lossy(&decoded);
    format!("{text}\n{decoded}").to_lowercase()
}

fn hex(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|digit| digit as u8)
}

/// Step 3: a term occurs when its lower-cased form is a substring of the haystack.
fn occurs(hay: &str, term: &str) -> bool {
    hay.contains(&term.to_lowercase())
}

/// Step 4, with no status given: the digits appear with no digit directly before or after them,
/// so `403` is not found in `14031`.
pub(super) fn standalone_number(hay: &str, digits: &str) -> bool {
    let (hay, digits) = (hay.as_bytes(), digits.as_bytes());
    if digits.is_empty() || hay.len() < digits.len() {
        return false;
    }
    hay.windows(digits.len()).enumerate().any(|(at, window)| {
        window == digits
            && !(at > 0 && hay[at - 1].is_ascii_digit())
            && !hay
                .get(at + digits.len())
                .is_some_and(|after| after.is_ascii_digit())
    })
}

/// Step 5.
fn signal_matches(signal: &ArkSupportSignal, hay: &str, status: Option<u16>) -> bool {
    let all = signal.all.as_deref().unwrap_or_default();
    let any = signal.any.as_deref().unwrap_or_default();
    let none = signal.none.as_deref().unwrap_or_default();
    if all.is_empty() && any.is_empty() && signal.status.is_none() {
        return false;
    }
    if !all.iter().all(|term| occurs(hay, term)) {
        return false;
    }
    if !any.is_empty() && !any.iter().any(|term| occurs(hay, term)) {
        return false;
    }
    if none.iter().any(|term| occurs(hay, term)) {
        return false;
    }
    match (signal.status, status) {
        (None, _) => true,
        (Some(wanted), Some(given)) => i64::from(given) == wanted,
        (Some(wanted), None) => standalone_number(hay, &wanted.to_string()),
    }
}

/// A library as the lexicon spells it, or `None` when the caller named none.
pub(super) fn normalize_library(library: Option<&str>) -> Option<String> {
    library
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_lowercase)
}

/// Steps 6 to 9: the skills that match, best first.
pub(super) fn matches(
    skills: &[ArkSupportSkill],
    text: &str,
    status: Option<u16>,
    library: Option<&str>,
    max: usize,
) -> Vec<ArkSupportMatch> {
    let hay = haystack(text);
    let library = normalize_library(library);

    let mut found: Vec<(i64, &ArkSupportSkill)> = Vec::new();
    for skill in skills {
        if let Some(library) = &library {
            if !skill.libraries.iter().any(|l| l == "*" || l == library) {
                continue;
            }
        }
        let (mut best, mut count) = (0i64, 0i64);
        for signal in &skill.signals {
            if signal_matches(signal, &hay, status) {
                count += 1;
                best = best.max(signal.weight.unwrap_or(5));
            }
        }
        if count > 0 {
            found.push((best + (count - 1).min(3), skill));
        }
    }
    // Higher score first, then the id, byte for byte: nothing here depends on the order of the
    // lexicon or on a locale.
    found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));

    found
        .into_iter()
        .take(max)
        .map(|(score, skill)| ArkSupportMatch {
            id: skill.id.clone(),
            title: skill.title.clone(),
            confidence: if score >= 8 {
                "high"
            } else if score >= 5 {
                "medium"
            } else {
                "low"
            }
            .to_string(),
            score,
            area: skill.area.clone(),
            side: skill.side.clone(),
            severity: skill.severity.clone(),
            looks_like: skill.looks_like.clone(),
            cause: skill.cause.clone(),
            confirm: skill.confirm.clone(),
            probe: skill.probe.clone(),
            fix: skill.fix.clone(),
            avoid: skill.avoid.clone(),
            standards: skill.standards.clone(),
            docs: skill.docs.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The decoded half of the haystack.
    fn decoded(text: &str) -> String {
        let hay = haystack(text);
        hay.split_once('\n')
            .map(|(_, d)| d.to_string())
            .unwrap_or_default()
    }

    #[test]
    fn ascii_percent_escapes_are_decoded_once_and_nothing_else_is_touched() {
        assert_eq!(
            decoded("iss=https%3A%2F%2Fidp.example.com%2Ft"),
            "iss=https://idp.example.com/t"
        );
        assert_eq!(decoded("%3a%2f"), ":/", "either case of the hex digits");
        // Lower-casing is the haystack's, not the decoder's.
        assert_eq!(decoded("%41%5A"), "az");
        // 0x80 and above is not ASCII: left as pasted, whatever it would decode to.
        assert_eq!(decoded("caf%C3%A9 %80 %FF"), "caf%c3%a9 %80 %ff");
        // Malformed: not two hex digits, or cut short at the end of the text.
        assert_eq!(decoded("100%zz %4 %g1 50%"), "100%zz %4 %g1 50%");
        assert_eq!(decoded("%4"), "%4");
        assert_eq!(decoded("%"), "%");
        assert_eq!(decoded("x%41"), "xa", "an escape may end the text");
        // One pass: %25 becomes %, and the % it made is not read again.
        assert_eq!(decoded("%2541"), "%41");
        assert_eq!(decoded("a+b"), "a+b", "+ is not a space here");
        assert_eq!(decoded("Grüße %2F é"), "grüße / é");
    }

    #[test]
    fn the_haystack_holds_the_text_as_pasted_and_as_decoded() {
        assert_eq!(haystack("A%2FB"), "a%2fb\na/b");
        assert_eq!(haystack(""), "\n");
    }

    #[test]
    fn a_status_in_the_text_must_stand_alone() {
        assert!(standalone_number("got 403 forbidden", "403"));
        assert!(standalone_number("403", "403"));
        assert!(standalone_number("http403: no", "403"));
        assert!(standalone_number("code=1403x then 403.", "403"));
        assert!(!standalone_number("order 14031", "403"));
        assert!(!standalone_number("4033", "403"));
        assert!(!standalone_number("1403", "403"));
        assert!(!standalone_number("40", "403"));
        assert!(!standalone_number("", "403"));
        assert!(!standalone_number("403", ""));
    }

    #[test]
    fn a_status_that_was_given_decides_and_the_text_is_not_searched_for_one() {
        let signal = ArkSupportSignal {
            status: Some(403),
            ..ArkSupportSignal::default()
        };
        assert!(signal_matches(&signal, "nothing", Some(403)));
        assert!(!signal_matches(&signal, "it said 403", Some(404)));
        assert!(signal_matches(&signal, "it said 403", None));
        assert!(!signal_matches(&signal, "it said 4030", None));
    }

    #[test]
    fn a_signal_needs_all_one_of_any_and_none_of_none() {
        let terms = |items: &[&str]| Some(items.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let signal = ArkSupportSignal {
            all: terms(&["alpha", "Beta"]),
            any: terms(&["gamma", "delta"]),
            none: terms(&["omega"]),
            ..ArkSupportSignal::default()
        };
        assert!(signal_matches(&signal, "alpha beta delta", None));
        assert!(!signal_matches(&signal, "alpha delta", None), "all");
        assert!(!signal_matches(&signal, "alpha beta", None), "any");
        assert!(
            !signal_matches(&signal, "alpha beta gamma omega", None),
            "none"
        );
        // Neither all, any nor status: never, whatever the text.
        let empty = ArkSupportSignal {
            none: terms(&["omega"]),
            weight: Some(10),
            ..ArkSupportSignal::default()
        };
        assert!(!signal_matches(&empty, "anything", Some(200)));
        // An empty list is an absent one.
        let hollow = ArkSupportSignal {
            all: terms(&[]),
            any: terms(&[]),
            ..ArkSupportSignal::default()
        };
        assert!(!signal_matches(&hollow, "anything", None));
    }
}
