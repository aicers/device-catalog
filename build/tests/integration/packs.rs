//! What a build puts in a pack.

use std::collections::BTreeSet;

use device_catalog_build::{
    catalog::Dropped,
    pack::{Changes, Pack},
    rows::RuleFile,
};
use serde_json::{Value, json};

use crate::repo::{BUILT_AT, Repo, converted, source, valid_rows};

const FILES: [&str; 16] = [
    "NOTICE",
    "changes.json",
    "dhcp.jsonl",
    "dhcp_vendor_class.jsonl",
    "eol.jsonl",
    "manifest.json",
    "mdns.jsonl",
    "normalize.jsonl",
    "oui.jsonl",
    "products.jsonl",
    "roles.jsonl",
    "ssdp.jsonl",
    "ssh.jsonl",
    "syn.jsonl",
    "ua/regexes.json",
    "ua_map.jsonl",
];

/// A repository with rows in every table.
fn full_repo() -> Repo {
    let repo = Repo::new();
    for table in ["dhcp", "syn", "ssdp", "mdns", "roles", "ua_map", "products"] {
        repo.table(table, &valid_rows(table));
    }
    repo
}

fn oui(id: &str, vendor: &str) -> (RuleFile, Value) {
    let row =
        json!({"id": id, "prefix": "001122", "bits": 24, "vendor": vendor, "grade": "medium"});
    (RuleFile::Oui, row)
}

fn rows(pack: &Pack, name: &str) -> Vec<Value> {
    std::str::from_utf8(&pack.files[name])
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn changes(pack: &Pack) -> Changes {
    serde_json::from_slice(&pack.files["changes.json"]).unwrap()
}

#[test]
fn equal_inputs_give_equal_bytes() {
    let rules = [oui("b", "Apple"), oui("a", "Apple")];
    let previous = full_repo().pack("20261217.1", Vec::new(), None);
    let build = |rules: &[(RuleFile, Value)]| {
        full_repo()
            .build("20261218.1", converted(rules), Some(&previous))
            .unwrap()
            .pack
    };
    let pack = build(&rules);
    assert_eq!(pack, build(&rules));
    // Nor does the order a source lists its rules in matter.
    let [b, a] = &rules;
    assert_eq!(pack, build(&[a.clone(), b.clone()]));
}

#[test]
fn archive_entries_are_sorted_dated_and_unowned() {
    let pack = full_repo()
        .build("20261218.1", Vec::new(), None)
        .unwrap()
        .pack;
    let tar = zstd::decode_all(pack.as_slice()).unwrap();
    let mut names = Vec::new();
    for entry in tar::Archive::new(tar.as_slice()).entries().unwrap() {
        let entry = entry.unwrap();
        let header = entry.header();
        assert_eq!(header.mtime().unwrap(), u64::try_from(BUILT_AT).unwrap());
        assert_eq!((header.uid().unwrap(), header.gid().unwrap()), (0, 0));
        assert_eq!(header.username().unwrap(), Some(""));
        assert_eq!(header.groupname().unwrap(), Some(""));
        assert_eq!(header.mode().unwrap(), 0o644);
        names.push(entry.path().unwrap().to_str().unwrap().to_owned());
    }
    assert_eq!(names, FILES);
}

#[test]
fn a_repository_without_rules_gives_every_file() {
    let pack = Repo::new().pack("00000000.0", Vec::new(), None);
    let names: BTreeSet<_> = pack.files.keys().map(String::as_str).collect();
    let expected: BTreeSet<_> = FILES
        .into_iter()
        .filter(|name| *name != "manifest.json")
        .collect();
    assert_eq!(names, expected);
    for (name, bytes) in &pack.files {
        let has_content = [
            "NOTICE",
            "changes.json",
            "normalize.jsonl",
            "ua/regexes.json",
        ];
        assert_eq!(
            bytes.is_empty(),
            !has_content.contains(&name.as_str()),
            "{name}"
        );
    }
    let regexes: Value = serde_json::from_slice(&pack.files["ua/regexes.json"]).unwrap();
    assert_eq!(
        regexes,
        json!({"user_agent_parsers": [], "os_parsers": [], "device_parsers": []})
    );
}

#[test]
fn rows_reach_the_pack_without_their_evidence() {
    let pack = full_repo().pack("20261218.1", Vec::new(), None);
    for table in ["dhcp", "syn", "ssdp", "mdns", "roles", "ua_map", "products"] {
        let mut expected = valid_rows(table);
        for row in &mut expected {
            row.as_object_mut().unwrap().remove("evidence");
        }
        assert_eq!(rows(&pack, &format!("{table}.jsonl")), expected);
    }
}

#[test]
fn the_manifest_names_the_build_its_files_and_its_sources() {
    let repo = full_repo();
    let sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let mut copied = source("copied");
    copied["version"] = json!("2026-12-18");
    copied["files"] = json!([{"name": "a.csv", "sha256": sha256}]);
    repo.source("copied", &copied);
    repo.write("sources/copied/files/a.csv", b"abc");

    // `Pack::read` has checked the digests of the files.
    let pack = repo.pack("20261218.1", Vec::new(), None);
    let manifest = serde_json::to_value(&pack.manifest).unwrap();
    assert_eq!(manifest["format"], 1);
    assert_eq!(manifest["version"], "20261218.1");
    assert_eq!(manifest["built_at"], "2026-12-18T12:32:19Z");
    assert_eq!(
        manifest["files"].as_object().unwrap().len(),
        FILES.len() - 1
    );
    assert_eq!(
        manifest["sources"],
        json!([
            {"name": "copied", "version": "2026-12-18", "license": "MIT", "url": "https://example.com/copied",
                "files": [{"name": "a.csv", "sha256": sha256}]},
            {"name": "sample", "version": "0123456789abcdef0123456789abcdef01234567", "license": "MIT",
                "url": "https://example.com/sample"},
        ])
    );
    let notice = std::str::from_utf8(&pack.files["NOTICE"]).unwrap();
    for name in ["copied", "sample"] {
        assert!(notice.contains(&format!("Copyright {name}\n")), "{notice}");
        assert!(notice.contains(&format!("Terms of {name}\n")), "{notice}");
        assert!(notice.contains(&format!("https://example.com/{name}/LICENSE")));
    }
}

#[test]
fn source_rules_that_do_not_compile_are_dropped_and_listed() {
    let vendor_class = |id: &str, pattern: &str| {
        let row =
            json!({"id": id, "pattern": pattern, "result": {"vendor": "Apple"}, "grade": "low"});
        (RuleFile::DhcpVendorClass, row)
    };
    let mut conversion = converted(&[vendor_class("good", "^a"), vendor_class("bad", "(?<!b)a")]);
    let emptied = Dropped {
        source: "sample".to_owned(),
        rule: "another rule".to_owned(),
        field: Some("vendor".to_owned()),
        reason: "no such vendor".to_owned(),
        unmapped: Vec::new(),
    };
    conversion[0].dropped.push(emptied.clone());

    let built = Repo::new().build("00000000.0", conversion, None).unwrap();
    let pack = Pack::read(&built.pack).unwrap();
    let ids: Vec<_> = rows(&pack, "dhcp_vendor_class.jsonl")
        .iter()
        .map(|row| row["id"].clone())
        .collect();
    assert_eq!(ids, ["good"]);
    assert_eq!(changes(&pack).rules.added, ["good"]);

    let [first, second] = built.dropped.as_slice() else {
        panic!("{:?}", built.dropped)
    };
    assert_eq!(*first, emptied);
    assert_eq!(
        (second.source.as_str(), second.rule.as_str()),
        ("sample", "rule of bad")
    );
    assert!(
        second
            .reason
            .starts_with("`pattern` does not compile: look-around")
    );
    let list = String::from_utf8(Dropped::to_jsonl(&built.dropped).unwrap()).unwrap();
    assert_eq!(list.lines().count(), 2);
    assert!(!list.lines().last().unwrap().contains("field"));
}

#[test]
fn changes_compare_with_the_previous_pack() {
    let repo = Repo::new();
    repo.source("gone", &source("gone"));
    repo.table("ssdp", &valid_rows("ssdp"));
    let first = repo.pack(
        "20261218.9",
        converted(&[
            oui("kept", "Apple"),
            oui("renamed", "Apple"),
            oui("z", "Apple"),
        ]),
        None,
    );
    let change = changes(&first);
    assert_eq!(change.previous_version, None);
    assert_eq!(change.rules.added, ["kept", "renamed", "ssdp-1", "z"]);
    assert_eq!(change.rules.changed, [""; 0]);
    assert_eq!(change.rules.removed, [""; 0]);
    let to = |pack: &Pack| serde_json::to_value(changes(pack).sources).unwrap();
    let commit = "0123456789abcdef0123456789abcdef01234567";
    assert_eq!(
        to(&first),
        json!([{"name": "gone", "from": null, "to": commit}, {"name": "sample", "from": null, "to": commit}])
    );

    std::fs::remove_dir_all(repo.path().join("sources/gone")).unwrap();
    let mut moved = source("sample");
    moved["version"] = json!("2026-12-19");
    repo.source("sample", &moved);
    repo.source("same", &source("same"));
    let mut normalize = crate::repo::normalize_rows();
    normalize.push(json!({"kind": "vendor", "value": "HP"}));
    repo.table("normalize", &normalize);
    let second = repo.pack(
        "20261218.10",
        converted(&[oui("kept", "Apple"), oui("renamed", "HP"), oui("new", "HP")]),
        Some(&first),
    );
    let change = changes(&second);
    assert_eq!(change.previous_version.as_deref(), Some("20261218.9"));
    assert_eq!(change.rules.added, ["new"]);
    assert_eq!(change.rules.changed, ["renamed"]);
    assert_eq!(change.rules.removed, ["z"]);
    assert_eq!(
        to(&second),
        json!([
            {"name": "gone", "from": commit, "to": null},
            {"name": "same", "from": null, "to": commit},
            {"name": "sample", "from": commit, "to": "2026-12-19"},
        ])
    );

    // Evidence is not in the pack, so a change to it is not a change.
    let mut row = valid_rows("ssdp")[0].clone();
    row["evidence"] = crate::repo::evidence();
    repo.table("ssdp", &[row]);
    let rules = [oui("kept", "Apple"), oui("renamed", "HP"), oui("new", "HP")];
    let third = changes(&repo.pack("00000000.0", converted(&rules), Some(&second)));
    assert_eq!(
        serde_json::to_value(third.rules).unwrap(),
        json!({"added": [], "changed": [], "removed": []})
    );
    assert!(third.sources.is_empty());
}

#[test]
fn the_previous_pack_must_be_an_older_release() {
    let repo = Repo::new();
    let release = repo.pack("20261218.2", Vec::new(), None);
    for version in ["20261218.2", "20261218.1"] {
        assert!(repo.build(version, Vec::new(), Some(&release)).is_err());
    }
    let untagged = repo.pack("00000000.0", Vec::new(), None);
    assert!(
        repo.build("20261218.3", Vec::new(), Some(&untagged))
            .is_err()
    );
}

#[test]
fn packs_over_the_size_limit_are_refused() {
    const LIMIT: usize = 64 * 1024 * 1024;
    let repo = Repo::new();
    repo.write("sources/sample/LICENSE", &vec![b'a'; LIMIT]);
    let error = repo
        .build("00000000.0", Vec::new(), None)
        .unwrap_err()
        .to_string();
    assert!(error.contains("the unpacked pack is"), "{error}");

    let error = Pack::read(&vec![0; LIMIT + 1]).unwrap_err().to_string();
    assert!(error.contains("the pack file is"), "{error}");
}

#[test]
fn a_pack_that_does_not_match_its_manifest_is_refused() {
    let pack = Repo::new()
        .build("20261218.1", Vec::new(), None)
        .unwrap()
        .pack;
    let mut tar = zstd::decode_all(pack.as_slice()).unwrap();
    let text = b"Third-party";
    let at = tar
        .windows(text.len())
        .position(|window| window == text)
        .unwrap();
    tar[at] = b't';
    let changed = zstd::bulk::compress(&tar, 1).unwrap();
    let error = Pack::read(&changed).unwrap_err().to_string();
    assert!(error.contains("do not match its manifest"), "{error}");
    assert!(Pack::read(&pack[..pack.len() / 2]).is_err());
}
