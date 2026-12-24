//! What a build puts in a pack.

use std::collections::BTreeSet;

use device_catalog_build::{
    catalog::Dropped,
    pack::{Changes, Pack},
    rows::RuleFile,
};
use serde_json::{Value, json};

use crate::repo::{BUILT_AT, Repo, converted, evidence, source, valid_rows};

const FILES: [&str; 18] = [
    "NOTICE",
    "changes.json",
    "dhcp.jsonl",
    "dhcp_vendor_class.jsonl",
    "eol.jsonl",
    "host_os.jsonl",
    "host_vendor.jsonl",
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

/// The tables whose rows reach the pack as they are, without their evidence.
const TABLES: [&str; 10] = [
    "dhcp",
    "syn",
    "ssdp",
    "mdns",
    "roles",
    "ua_map",
    "products",
    "eol",
    "host_os",
    "host_vendor",
];

/// A repository with rows in every table.
fn full_repo() -> Repo {
    let repo = Repo::new();
    for table in TABLES {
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
    for table in TABLES {
        let mut expected = valid_rows(table);
        for row in &mut expected {
            row.as_object_mut().unwrap().remove("evidence");
        }
        assert_eq!(rows(&pack, &format!("{table}.jsonl")), expected);
    }
}

#[test]
fn an_empty_os_minor_is_told_from_one_left_out() {
    let pack = full_repo().pack("20261218.1", Vec::new(), None);
    let cells = |id: &str| {
        let rows = rows(&pack, "ua_map.jsonl");
        let row = rows.iter().find(|row| row["id"] == id).unwrap();
        (row.get("os_major").cloned(), row.get("os_minor").cloned())
    };
    assert_eq!(cells("ua-1"), (None, None));
    assert_eq!(cells("ua-3"), (Some(json!("11")), None));
    assert_eq!(cells("ua-4"), (Some(json!("11")), Some(json!(""))));
    assert_eq!(cells("ua-5"), (Some(json!("24")), Some(json!("04"))));
}

#[test]
fn end_of_support_rows_are_written_in_id_order() {
    let repo = Repo::new();
    let [first, second] = valid_rows("eol").try_into().unwrap();
    repo.table("eol", &[second, first]);
    let pack = repo.pack("20261218.1", Vec::new(), None);
    assert_eq!(
        std::str::from_utf8(&pack.files["eol.jsonl"]).unwrap(),
        concat!(
            r#"{"id":"eol-1","os_name":"Ubuntu","os_version":"24.04","eol":"2029-05-31"}"#,
            "\n",
            r#"{"id":"eol-2","os_name":"Ubuntu","eol":"2029-05-31"}"#,
            "\n",
        )
    );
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
    assert_eq!(manifest["format"], 3);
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
    row["evidence"] = evidence();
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
fn changes_hold_the_end_of_support_rows() {
    let row = |id: &str, version: Option<&str>, eol: &str| {
        let mut row = json!({"id": id, "os_name": "Ubuntu", "eol": eol, "evidence": evidence()});
        if let Some(version) = version {
            row["os_version"] = json!(version);
        }
        row
    };
    let windows = json!({"id": "eol-windows", "os_name": "Windows 11", "eol": "2031-10-14",
        "evidence": evidence()});
    let repo = Repo::new();
    repo.table("ssdp", &valid_rows("ssdp"));
    let none = repo.pack("20261218.1", Vec::new(), None);

    repo.table(
        "eol",
        &[
            row("eol-changed", Some("24.04"), "2029-05-31"),
            row("eol-removed", None, "2029-05-31"),
            windows.clone(),
        ],
    );
    let first = repo.pack("20261218.2", Vec::new(), Some(&none));
    assert_eq!(
        serde_json::to_value(changes(&first).rules).unwrap(),
        json!({"added": ["eol-changed", "eol-removed", "eol-windows"], "changed": [], "removed": []})
    );

    // The evidence of a row is not in the pack, so a change to it is none.
    let mut windows = windows;
    windows["evidence"] = json!([{"kind": "document", "url": "https://example.com/windows"}]);
    repo.table(
        "eol",
        &[
            row("eol-changed", Some("24.04"), "2029-06-30"),
            row("eol-added", None, "2029-06-30"),
            windows,
        ],
    );
    let second = repo.pack("20261218.3", Vec::new(), Some(&first));
    assert_eq!(
        serde_json::to_value(changes(&second).rules).unwrap(),
        json!({"added": ["eol-added"], "changed": ["eol-changed"], "removed": ["eol-removed"]})
    );
}

/// The files formats 1 and 2 do not have.
const HOST_FILES: [&str; 2] = ["host_os.jsonl", "host_vendor.jsonl"];

/// Returns a pack file of this build as one of another `format`: with that
/// in its manifest and without the files `left_out`.
fn in_format(pack: &[u8], format: u32, left_out: &[&str]) -> Vec<u8> {
    let Pack {
        mut manifest,
        mut files,
        ..
    } = Pack::read(pack).unwrap();
    manifest.format = format;
    for name in left_out {
        manifest.files.remove(*name).unwrap();
        files.remove(*name).unwrap();
    }
    files.insert(
        "manifest.json".to_owned(),
        serde_json::to_vec(&manifest).unwrap(),
    );
    let mut archive = tar::Builder::new(Vec::new());
    for (name, bytes) in &files {
        let mut header = tar::Header::new_ustar();
        header.set_size(u64::try_from(bytes.len()).unwrap());
        archive
            .append_data(&mut header, name, bytes.as_slice())
            .unwrap();
    }
    zstd::bulk::compress(&archive.into_inner().unwrap(), 1).unwrap()
}

#[test]
fn the_previous_pack_may_be_of_format_1_2_or_3() {
    let repo = Repo::new();
    for table in ["dhcp", "syn", "ssdp", "mdns", "roles", "products"] {
        repo.table(table, &valid_rows(table));
    }
    // What format 1 takes: no OS versions of user agents, and no end of
    // support rows.
    let [os, device, ..] = &valid_rows("ua_map")[..] else {
        panic!("too few rows")
    };
    repo.table("ua_map", &[os.clone(), device.clone()]);
    let rules = [oui("kept", "Apple")];
    let released = repo
        .build("20261217.1", converted(&rules), None)
        .unwrap()
        .pack;

    repo.table("ua_map", &valid_rows("ua_map"));
    for table in ["eol", "host_os", "host_vendor"] {
        repo.table(table, &valid_rows(table));
    }
    for (format, left_out) in [(1, &HOST_FILES[..]), (2, &HOST_FILES), (3, &[])] {
        let previous = Pack::read(&in_format(&released, format, left_out)).unwrap();
        assert_eq!(previous.manifest.format, format);
        let pack = repo.pack("20261218.1", converted(&rules), Some(&previous));
        assert_eq!(pack.manifest.format, 3);
        let changes = changes(&pack);
        assert_eq!(changes.previous_version.as_deref(), Some("20261217.1"));
        assert_eq!(
            serde_json::to_value(changes.rules).unwrap(),
            json!({"added": ["eol-1", "eol-2", "host-os-1", "host-os-2", "host-vendor-1",
                "ua-3", "ua-4", "ua-5"], "changed": [], "removed": []})
        );
    }
    for format in [0, 4] {
        let error = Pack::read(&in_format(&released, format, &[]))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!(
                "the pack has format {format}, not one of [1, 2, 3]"
            )),
            "{error}"
        );
    }

    // A pack of format 3 has both files.
    for name in HOST_FILES {
        let previous = Pack::read(&in_format(&released, 3, &[name])).unwrap();
        let error = repo
            .build("20261218.1", Vec::new(), Some(&previous))
            .unwrap_err();
        let error = format!("{error:#}");
        assert!(
            error.contains(&format!("the pack has no {name}")),
            "{error}"
        );
    }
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
