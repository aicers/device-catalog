//! Regression checks against the allowed values of the 2026-12-19 captures.

use std::{collections::BTreeSet, fs};

use regex::Regex;
use serde_json::Value;

use crate::repo::Repo;

fn table(kind: &str) -> Vec<Value> {
    fs::read_to_string(format!(
        "{}/../tables/{kind}.jsonl",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
    .lines()
    .map(|line| serde_json::from_str(line).unwrap())
    .collect()
}

fn matches(kind: &str, row: &Value, observation: &Value) -> bool {
    let required: &[&str] = if kind == "dhcp" {
        &["param_req_list"]
    } else {
        &["ttl", "df", "window", "options"]
    };
    let optional = [
        "class_id",
        "client_id_type",
        "client_arch",
        "ip_ttl",
        "window_scale",
        "mss",
    ];
    required
        .iter()
        .copied()
        .chain(optional.into_iter().filter(|key| row.get(key).is_some()))
        .all(|key| {
            let Some(value) = observation.get(key) else {
                return false;
            };
            if key == "class_id" {
                Regex::new(row[key].as_str().unwrap())
                    .unwrap()
                    .is_match(value.as_str().unwrap())
            } else if key == "ttl" || key == "ip_ttl" {
                let observed = value.as_u64().unwrap();
                let initial = [64, 128, 255].into_iter().find(|ttl| *ttl >= observed);
                row[key].as_u64() == initial
            } else {
                row[key] == *value
            }
        })
}

#[test]
fn every_capture_matches_only_its_family_with_complete_evidence() {
    let captures: Vec<Value> = include_str!("captures.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for (kind, expected_observations, expected_rules) in [("dhcp", 62, 8), ("syn", 16, 4)] {
        let rules = table(kind);
        assert_eq!(rules.len(), expected_rules);
        let observations: Vec<_> = captures.iter().filter(|c| c["kind"] == kind).collect();
        assert_eq!(observations.len(), expected_observations);
        let mut covered = BTreeSet::new();
        for capture in &observations {
            let fingerprint = &capture["fingerprint"];
            let matched: Vec<_> = rules
                .iter()
                .filter(|row| matches(kind, row, fingerprint))
                .collect();
            assert_eq!(matched.len(), 1, "{capture}");
            for row in matched {
                covered.insert(row["id"].as_str().unwrap());
                assert_eq!(
                    row["result"],
                    serde_json::json!({"os_family": capture["family"]})
                );
                let grade = if kind == "syn" && capture["family"] == "linux" {
                    "low"
                } else {
                    "medium"
                };
                assert_eq!(row["grade"], grade);
                assert!(
                    row["evidence"]
                        .as_array()
                        .unwrap()
                        .contains(&capture["evidence"])
                );
                // Every lower TTL in the same initial-TTL bucket must still match.
                let ttl_key = if kind == "syn" { "ttl" } else { "ip_ttl" };
                let initial = fingerprint[ttl_key].as_u64().unwrap();
                let lower = if initial == 64 { 1 } else { 65 };
                for ttl in lower..=initial {
                    let mut routed = fingerprint.clone();
                    routed[ttl_key] = ttl.into();
                    assert!(matches(kind, row, &routed));
                }
                // Optional packet values are deliberately unnecessary for these rules.
                let mut minimal = fingerprint.clone();
                for key in [
                    "class_id",
                    "client_id_type",
                    "client_arch",
                    "ip_ttl",
                    "window_scale",
                    "mss",
                ] {
                    minimal.as_object_mut().unwrap().remove(key);
                }
                assert!(matches(kind, row, &minimal));
                let order_key = if kind == "syn" {
                    "options"
                } else {
                    "param_req_list"
                };
                minimal[order_key].as_array_mut().unwrap().swap(0, 1);
                assert!(!matches(kind, row, &minimal));
            }
        }
        assert_eq!(covered.len(), rules.len());
        // No unrelated capture may be claimed as evidence for a rule.
        for row in &rules {
            for evidence in row["evidence"].as_array().unwrap() {
                assert!(observations.iter().any(|capture| {
                    capture["evidence"] == *evidence && matches(kind, row, &capture["fingerprint"])
                }));
            }
        }
    }
}

#[test]
fn optional_conditions_require_a_present_matching_value() {
    for (kind, row, absent, present) in [
        (
            "dhcp",
            serde_json::json!({"param_req_list": [1,3], "class_id": "^MSFT 5\\.0$"}),
            serde_json::json!({"param_req_list": [1,3]}),
            serde_json::json!({"param_req_list": [1,3], "class_id": "MSFT 5.0"}),
        ),
        (
            "syn",
            serde_json::json!({"ttl": 64, "df": true, "window": 64240, "options": [2,4], "window_scale": 7}),
            serde_json::json!({"ttl": 64, "df": true, "window": 64240, "options": [2,4]}),
            serde_json::json!({"ttl": 64, "df": true, "window": 64240, "options": [2,4], "window_scale": 7}),
        ),
    ] {
        assert!(!matches(kind, &row, &absent));
        assert!(matches(kind, &row, &present));
    }
}

#[test]
fn captured_rules_reach_the_untagged_pack_without_evidence() {
    let repo = Repo::new();
    let previous = repo.pack("20261219.2", Vec::new(), None);
    for kind in ["dhcp", "syn"] {
        repo.table(kind, &table(kind));
    }
    let pack = repo.pack("00000000.0", Vec::new(), Some(&previous));
    let mut added = BTreeSet::new();
    for kind in ["dhcp", "syn"] {
        let file = format!("{kind}.jsonl");
        let written: Vec<Value> = std::str::from_utf8(pack.files.get(&file).unwrap())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let mut expected = table(kind);
        for row in &mut expected {
            row.as_object_mut().unwrap().remove("evidence");
            added.insert(row["id"].as_str().unwrap().to_owned());
        }
        expected.sort_unstable_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        assert_eq!(written, expected, "{kind}");
    }
    let changes: Value = serde_json::from_slice(pack.files.get("changes.json").unwrap()).unwrap();
    assert_eq!(
        changes["rules"],
        serde_json::json!({"added": added, "changed": [], "removed": []})
    );
}
