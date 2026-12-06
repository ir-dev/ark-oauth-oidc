//! Ark Support: the cases every implementation of the matcher passes, and the rules behind them
//! (`agents/agent-002-support/MATCHING.md` in the repository).
//!
//! The lexicon and the cases are generated copies that grow from release to release, so nothing
//! here names a skill of the shipped lexicon: the cases are run as data, and the rules are shown
//! on a small lexicon built in the test.

use ark_oauth_client::support::{self, ArkSupportReport, ArkSupportSkill};
use serde_json::{Value, json};

const CASES: &str = include_str!("support_cases.json");

#[test]
fn every_shared_case_matches_the_skill_it_names_first() {
    let cases: Value = serde_json::from_str(CASES).expect("the cases file is JSON");
    let cases = cases["cases"].as_array().expect("cases");
    assert!(!cases.is_empty());
    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap_or("(unnamed)");
        let text = case["text"].as_str().expect("a case has text");
        let status = case
            .get("status")
            .and_then(Value::as_u64)
            .map(|status| status as u16);
        let library = case.get("library").and_then(Value::as_str);
        let expect = case["expect"].as_str();
        if let Some(id) = expect {
            assert!(
                support::skill(id).is_some(),
                "case '{name}' expects '{id}', which is not a skill of this lexicon"
            );
        }
        let report = support::diagnose(text, status, library, None);
        let got = report.matches.first().map(|found| found.id.as_str());
        if got != expect {
            failures.push(format!(
                "case '{name}': expected {expect:?}, got {:?}",
                report
                    .matches
                    .iter()
                    .map(|m| format!("{}:{}", m.id, m.score))
                    .collect::<Vec<_>>()
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases failed:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

/// A lexicon small enough to read the rules off.
fn small() -> Vec<ArkSupportSkill> {
    let skill = |id: &str, libraries: Value, signals: Value| -> ArkSupportSkill {
        serde_json::from_value(json!({
            "id": id, "title": format!("Title of {id}"), "area": "sign-in", "libraries": libraries,
            "side": "client", "severity": "blocker", "looks_like": "Something else.",
            "symptoms": ["It does not work."], "signals": signals, "cause": "A cause.",
            "confirm": [{"do": "Look.", "run": "curl -i {app}", "expect": "200"}, {"do": "Look again."}],
            "probe": null,
            "fix": [
                {"who": "developer", "do": "Change the setting.",
                 "settings": {"rust": "rust_setting", "python": "python_setting", "dotnet": "DotnetSetting"}},
                {"who": "operator", "do": "Change the client.", "settings": {"server": "Console"}},
                {"who": "hosting", "do": "Change the proxy."}
            ],
            "avoid": ["Guessing."], "standards": ["RFC 6749"], "docs": ["README.md", "CHANGELOG.md"]
        }))
        .unwrap()
    };
    vec![
        // One signal of weight 9.
        skill(
            "zeta",
            json!(["*"]),
            json!([{"all": ["alpha"], "weight": 9}]),
        ),
        // The same score from 7, plus one for each further matching signal.
        skill(
            "beta",
            json!(["rust", "python"]),
            json!([
                {"all": ["alpha"], "weight": 7},
                {"any": ["alpha", "nowhere"], "weight": 2},
                {"all": ["alpha"], "none": ["nowhere"]},
                {"all": ["nowhere"], "weight": 10}
            ]),
        ),
        // Five matching signals: the further ones count for 3 at most.
        skill(
            "many",
            json!(["dotnet"]),
            json!([
                {"all": ["alpha"], "weight": 4}, {"all": ["alpha"], "weight": 1},
                {"all": ["alpha"], "weight": 1}, {"all": ["alpha"], "weight": 1},
                {"all": ["alpha"], "weight": 1}
            ]),
        ),
        // No weight named: 5.
        skill("plain", json!(["*"]), json!([{"all": ["gamma"]}])),
        skill(
            "weak",
            json!(["*"]),
            json!([{"all": ["gamma"], "weight": 4}]),
        ),
        // Status only.
        skill(
            "status",
            json!(["*"]),
            json!([{"status": 418, "weight": 6}]),
        ),
        // A signal with neither all, any nor status never matches.
        skill(
            "never",
            json!(["*"]),
            json!([{"none": ["nowhere"], "weight": 10}]),
        ),
    ]
}

fn ids(report: &ArkSupportReport) -> Vec<(&str, i64, &str)> {
    report
        .matches
        .iter()
        .map(|m| (m.id.as_str(), m.score, m.confidence.as_str()))
        .collect()
}

#[test]
fn the_score_is_the_best_weight_plus_one_for_each_further_signal_at_most_three() {
    let skills = small();
    let report = support::diagnose_skills(&skills, "ALPHA", None, None, None);
    assert_eq!(
        ids(&report),
        [
            // 7 + 2 further signals = 9, level with zeta's 9: the id decides, ascending.
            ("beta", 9, "high"),
            ("zeta", 9, "high"),
            // 4 + min(3, 4 further) = 7.
            ("many", 7, "medium"),
        ]
    );
    assert_eq!(report.lexicon_version, support::lexicon_version());

    let report = support::diagnose_skills(&skills, "gamma", None, None, None);
    assert_eq!(ids(&report), [("plain", 5, "medium"), ("weak", 4, "low")]);

    let nothing = support::diagnose_skills(&skills, "nothing known here", None, None, None);
    assert!(nothing.matches.is_empty(), "it never guesses");
    let empty = support::diagnose_skills(&skills, "", None, None, None);
    assert!(empty.matches.is_empty());
}

#[test]
fn a_named_library_hides_what_cannot_show_there() {
    let skills = small();
    let seen = |library: Option<&str>| {
        support::diagnose_skills(&skills, "alpha", None, library, None)
            .matches
            .into_iter()
            .map(|m| m.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(seen(None), ["beta", "zeta", "many"]);
    assert_eq!(seen(Some("rust")), ["beta", "zeta"]);
    assert_eq!(
        seen(Some(" Rust ")),
        ["beta", "zeta"],
        "trimmed, case ignored"
    );
    assert_eq!(seen(Some("dotnet")), ["zeta", "many"]);
    assert_eq!(seen(Some("browser")), ["zeta"]);
    assert_eq!(seen(Some("  ")), seen(None), "blank is no library");
}

#[test]
fn a_status_is_the_one_given_or_else_a_number_standing_alone_in_the_text() {
    let skills = small();
    let found = |text: &str, status: Option<u16>| {
        !support::diagnose_skills(&skills, text, status, None, None)
            .matches
            .is_empty()
    };
    assert!(found("", Some(418)));
    assert!(!found("it said 418", Some(500)), "the status given decides");
    assert!(found("HTTP/1.1 418 I'm a teapot", None));
    assert!(found("status=418", None));
    assert!(!found("order 14180", None));
    assert!(!found("4181", None));
    assert!(found("%34%31%38", None), "found in the decoded text too");
}

#[test]
fn percent_escapes_are_decoded_before_matching_ascii_only() {
    let skills: Vec<ArkSupportSkill> = vec![
        serde_json::from_value(json!({
            "id": "link", "libraries": ["*"], "signals": [{"all": ["iss=https://idp"], "weight": 9}]
        }))
        .unwrap(),
        serde_json::from_value(json!({
            "id": "accent", "libraries": ["*"], "signals": [{"all": ["café"], "weight": 9}]
        }))
        .unwrap(),
        serde_json::from_value(json!({
            "id": "raw", "libraries": ["*"], "signals": [{"all": ["%zz"], "weight": 9}]
        }))
        .unwrap(),
    ];
    let first = |text: &str| {
        support::diagnose_skills(&skills, text, None, None, None)
            .matches
            .first()
            .map(|m| m.id.clone())
    };
    assert_eq!(
        first("?iss=https%3A%2F%2Fidp.example.com").as_deref(),
        Some("link")
    );
    assert_eq!(
        first("?ISS=HTTPS%3a%2f%2fIDP.example.com").as_deref(),
        Some("link")
    );
    assert_eq!(
        first("?iss=https://idp.example.com").as_deref(),
        Some("link")
    );
    // Decoded once: a doubly escaped value is not a link yet.
    assert_eq!(first("?iss=https%253A%252F%252Fidp.example.com"), None);
    // Not ASCII: the escapes stay as they were pasted, so they do not spell the word.
    assert_eq!(first("caf%C3%A9"), None);
    assert_eq!(first("CAFÉ").as_deref(), Some("accent"));
    // Malformed: left alone, and still there to be matched as text.
    assert_eq!(first("100%ZZ").as_deref(), Some("raw"));
    assert_eq!(first("ends with %"), None);
}

#[test]
fn max_limits_the_matches_and_five_is_the_default() {
    let many: Vec<ArkSupportSkill> = (0..8)
        .map(|n| {
            serde_json::from_value(json!({
                "id": format!("skill-{n}"), "libraries": ["*"], "signals": [{"all": ["alpha"]}]
            }))
            .unwrap()
        })
        .collect();
    let count = |max: Option<usize>| {
        support::diagnose_skills(&many, "alpha", None, None, max)
            .matches
            .len()
    };
    assert_eq!(support::DEFAULT_MAX, 5);
    assert_eq!(count(None), 5);
    assert_eq!(count(Some(2)), 2);
    assert_eq!(count(Some(0)), 0);
    assert_eq!(count(Some(100)), 8);
    let first_two = support::diagnose_skills(&many, "alpha", None, None, Some(2));
    assert_eq!(
        ids(&first_two),
        [("skill-0", 5, "medium"), ("skill-1", 5, "medium")]
    );
}

#[test]
fn the_report_is_json_with_the_field_names_every_implementation_uses() {
    let skills = small();
    let report = support::diagnose_skills(&skills, "alpha", None, Some("rust"), Some(1));
    let json = serde_json::to_value(&report).unwrap();
    let mut top: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    top.sort_unstable();
    assert_eq!(top, ["lexicon_version", "matches"]);
    let found = json["matches"][0].as_object().unwrap();
    let mut names: Vec<&str> = found.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "area",
            "avoid",
            "cause",
            "confidence",
            "confirm",
            "docs",
            "fix",
            "id",
            "looks_like",
            "probe",
            "score",
            "severity",
            "side",
            "standards",
            "title"
        ]
    );
    assert_eq!(found["id"], "beta");
    assert_eq!(found["score"], 9);
    assert_eq!(found["confidence"], "high");
    assert_eq!(found["probe"], Value::Null);
    assert_eq!(
        found["confirm"],
        json!([{"do": "Look.", "run": "curl -i {app}", "expect": "200"}, {"do": "Look again."}])
    );
    assert_eq!(found["fix"][0]["settings"]["rust"], "rust_setting");
    assert_eq!(
        found["fix"][2],
        json!({"who": "hosting", "do": "Change the proxy."})
    );
    // And back: a report passed between tools reads as the one that was written.
    let read: ArkSupportReport = serde_json::from_value(json).unwrap();
    assert_eq!(read, report);
}

#[test]
fn the_text_form_shows_one_library_s_settings_or_every_library_s() {
    let skills = small();
    let report = support::diagnose_skills(&skills, "alpha", None, Some("rust"), None);

    let for_rust = support::format_report(&report, Some("rust"));
    assert_eq!(
        for_rust,
        "1. Title of beta [high] (beta)\n\
         \x20  Looks like: Something else.\n\
         \x20  Cause: A cause.\n\
         \x20  Confirm: Look. Run: curl -i {app} Expect: 200\n\
         \x20  Confirm: Look again.\n\
         \x20  Fix (developer): Change the setting.\n\
         \x20     rust: rust_setting\n\
         \x20  Fix (operator): Change the client.\n\
         \x20     server: Console\n\
         \x20  Fix (hosting): Change the proxy.\n\
         \x20  Avoid: Guessing.\n\
         \x20  Docs: README.md, CHANGELOG.md\n\
         \n\
         2. Title of zeta [high] (zeta)\n\
         \x20  Looks like: Something else.\n\
         \x20  Cause: A cause.\n\
         \x20  Confirm: Look. Run: curl -i {app} Expect: 200\n\
         \x20  Confirm: Look again.\n\
         \x20  Fix (developer): Change the setting.\n\
         \x20     rust: rust_setting\n\
         \x20  Fix (operator): Change the client.\n\
         \x20     server: Console\n\
         \x20  Fix (hosting): Change the proxy.\n\
         \x20  Avoid: Guessing.\n\
         \x20  Docs: README.md, CHANGELOG.md"
    );
    assert_eq!(
        support::format_report(&report, Some(" RUST ")),
        for_rust,
        "the library is trimmed and its case ignored"
    );

    // No library named: every library's setting, in the order of their names.
    let for_all = support::format_report(&report, None);
    assert!(
        for_all.contains(
            "   Fix (developer): Change the setting.\n\
             \x20     dotnet: DotnetSetting\n\
             \x20     python: python_setting\n\
             \x20     rust: rust_setting\n\
             \x20  Fix (operator): Change the client.\n\
             \x20     server: Console\n"
        ),
        "{for_all}"
    );
    assert_eq!(support::format_report(&report, Some("")), for_all);

    let nothing = support::diagnose_skills(&skills, "nothing known here", None, None, None);
    let said = support::format_report(&nothing, Some("rust"));
    assert!(said.starts_with("No known issue matched."), "{said}");
    assert!(said.contains("support::skills()"), "{said}");
}

#[test]
fn the_shipped_lexicon_answers_through_the_crate_root_too() {
    assert!(!ark_oauth_client::skills().is_empty());
    assert!(ark_oauth_client::lexicon_version() >= 1);
    assert_eq!(
        ark_oauth_client::lexicon_updated().len(),
        "2026-01-01".len()
    );
    let first = &ark_oauth_client::skills()[0];
    assert_eq!(ark_oauth_client::skill(&first.id), Some(first));
    assert_eq!(support::LIBRARY, "rust");
    // Asked about nothing it knows, the shipped lexicon says so in words and matches nothing.
    let report = ark_oauth_client::diagnose("", None, None, None);
    assert!(report.matches.is_empty());
    assert!(ark_oauth_client::format_report(&report, None).starts_with("No known issue matched."));
    let file: Value = serde_json::from_str(support::lexicon_json()).unwrap();
    assert_eq!(file["lexicon"], "ark-support");
}
