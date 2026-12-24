//! The rows on what hosts report of their OS and manufacturer: what the
//! checks accept and refuse, and what the rows of this repository give a
//! reader that follows `docs/FORMAT.md`.

use std::{cmp::Reverse, collections::BTreeSet, fs};

use device_catalog_build::{pack::Pack, rows::RuleFile};
use serde_json::{Value, json};

use crate::{
    checks::{assert_refused, with},
    repo::{Repo, converted, evidence, normalize_rows, valid_rows},
};

/// Reads a table of this repository.
fn table(name: &str) -> Vec<Value> {
    let path = format!("{}/../tables/{name}.jsonl", env!("CARGO_MANIFEST_DIR"));
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// What a host reports of its OS.
#[derive(Clone, Copy, Default)]
struct Host<'a> {
    family: &'a str,
    name: &'a str,
    /// The build of a Windows host, or the `VERSION_ID` of a Linux one.
    version: Option<&'a str>,
    edition: Option<&'a str>,
}

fn windows<'a>(name: &'a str, build: &'a str, edition: &'a str) -> Host<'a> {
    Host {
        family: "windows",
        name,
        version: (!build.is_empty()).then_some(build),
        edition: (!edition.is_empty()).then_some(edition),
    }
}

fn linux<'a>(name: &'a str, version_id: &'a str) -> Host<'a> {
    Host {
        family: "linux",
        name,
        version: (!version_id.is_empty()).then_some(version_id),
        edition: None,
    }
}

fn comparable(text: &str) -> String {
    text.trim().to_lowercase()
}

fn text(row: &Value, cell: &str) -> String {
    comparable(row[cell].as_str().unwrap())
}

/// Returns the OS name and version the rows give a host, as `docs/FORMAT.md`
/// says they are read.
fn os_of(rows: &[Value], normalize: &[Value], host: Host<'_>) -> Option<(String, Option<String>)> {
    let name = comparable(host.name);
    let is_windows = host.family == "windows";
    let build = host
        .version
        .filter(|_| is_windows)
        .and_then(|version| version.trim().split('.').next()?.parse::<u64>().ok());
    let row =
        rows.iter()
            .filter(|row| {
                let row_name = text(row, "name");
                row["os_family"] == host.family
                    && if is_windows {
                        name.starts_with(&row_name)
                    } else {
                        name == row_name
                    }
                    && row
                        .get("build")
                        .is_none_or(|cell| build.is_some() && cell.as_u64() == build)
                    && row.get("editions").is_none_or(|editions| {
                        host.edition.is_some_and(|edition| {
                            editions.as_array().unwrap().iter().any(|cell| {
                                comparable(cell.as_str().unwrap()) == comparable(edition)
                            })
                        })
                    })
            })
            .min_by_key(|row| {
                (
                    row.get("editions").is_none(),
                    Reverse(text(row, "name").len()),
                    row.get("build").is_none(),
                )
            })?;
    let os_name = row["os_name"].as_str().unwrap().to_owned();
    let version = if is_windows {
        row.get("os_version")
            .map(|version| version.as_str().unwrap().to_owned())
    } else {
        row.get("version_parts").and_then(|parts| {
            let parts = usize::try_from(parts.as_u64().unwrap()).unwrap();
            let reported = comparable(host.version?);
            let version = reported
                .split('.')
                .take(parts)
                .collect::<Vec<_>>()
                .join(".");
            normalize
                .iter()
                .filter(|row| row["kind"] == "os_version" && row["os_name"] == *os_name)
                .find(|row| text(row, "value") == version)
                .map(|row| row["value"].as_str().unwrap().to_owned())
        })
    };
    Some((os_name, version))
}

/// Returns the vendor the rows give a manufacturer text of SMBIOS.
fn vendor_of(rows: &[Value], reported: &str) -> Option<String> {
    rows.iter()
        .find(|row| text(row, "match") == comparable(reported))
        .map(|row| row["vendor"].as_str().unwrap().to_owned())
}

/// A row of Windows without the cells that are `null`.
fn windows_row(id: &str, name: &str, build: Value, editions: Value, os_name: &str) -> Value {
    let mut row = json!({"id": id, "os_family": "windows", "name": name, "os_name": os_name,
        "evidence": evidence()});
    for (cell, value) in [("build", build), ("editions", editions)] {
        if !value.is_null() {
            row[cell] = value;
        }
    }
    row
}

/// A repository with these OS names of Windows beside those of the others.
fn repo_with_names(names: &[&str]) -> Repo {
    let repo = Repo::new();
    let mut rows = normalize_rows();
    rows.extend(
        names
            .iter()
            .map(|name| json!({"kind": "os_name", "value": name, "family": "windows"})),
    );
    repo.table("normalize", &rows);
    repo
}

/// Asserts that the only problem of the rows is at the second for `reason`.
fn assert_second_refused(repo: &Repo, table: &str, rows: &[Value], reason: &str) {
    repo.table(table, rows);
    let problems = repo.problems();
    let [problem] = &problems[..] else {
        panic!("{rows:#?}\n{problems:#?}")
    };
    assert!(
        problem.starts_with(&format!("tables/{table}.jsonl:2: ")) && problem.contains(reason),
        "expected {reason:?}, got {problem}"
    );
}

#[test]
fn vendor_rows_are_checked() {
    let row = &valid_rows("host_vendor")[0];
    for (cell, value, reason) in [
        ("id", json!(" "), "`id` is empty"),
        ("match", json!(""), "`match` is blank"),
        ("match", json!(" \t"), "`match` is blank"),
        (
            "vendor",
            json!("Acme"),
            r#"vendor "Acme" is not in normalize.jsonl"#,
        ),
        ("grade", json!("high"), "unknown field `grade`"),
        ("vendor", Value::Null, "invalid type: null"),
    ] {
        assert_refused("host_vendor", &with(row, cell, Some(value)), reason);
    }
    for cell in ["match", "vendor"] {
        let reason = format!("missing field `{cell}`");
        assert_refused("host_vendor", &with(row, cell, None), &reason);
    }
    let other = |text: &str| {
        with(
            &with(row, "id", Some(json!("other"))),
            "match",
            Some(json!(text)),
        )
    };
    for text in ["Apple Inc.", " APPLE inc. "] {
        assert_second_refused(
            &Repo::new(),
            "host_vendor",
            &[row.clone(), other(text)],
            "is the same text as the one at tables/host_vendor.jsonl:1",
        );
    }
    let repo = Repo::new();
    repo.table("host_vendor", &[row.clone(), other("Apple")]);
    assert_eq!(repo.problems(), [""; 0]);
}

#[test]
fn os_rows_are_checked() {
    let [windows, linux] = &valid_rows("host_os")[..] else {
        panic!("not two rows")
    };
    let not_windows = "is not for a row whose `os_family` is \"windows\"";
    let not_linux = "is not for a row whose `os_family` is \"linux\"";
    for (row, cell, value, reason) in [
        (windows, "id", json!(""), "`id` is empty"),
        (windows, "grade", json!("low"), "unknown field `grade`"),
        (windows, "version_parts", json!(1), not_windows),
        (linux, "build", json!(1), not_linux),
        (linux, "editions", json!(["Core"]), not_linux),
        (linux, "os_version", json!("24.04"), not_linux),
        (
            linux,
            "os_family",
            json!("android"),
            "`os_family` is \"android\", not \"windows\" or \"linux\"",
        ),
        (
            linux,
            "os_family",
            json!("solaris"),
            "unknown variant `solaris`",
        ),
        (windows, "name", json!(" "), "`name` is blank"),
        (windows, "editions", json!([]), "`editions` is empty"),
        (
            windows,
            "editions",
            json!(["Core", " "]),
            "`editions` has a blank text",
        ),
        (linux, "version_parts", json!(0), "`version_parts` is 0"),
        (linux, "version_parts", json!(-1), "expected u32"),
        (windows, "build", json!("26100"), "expected u32"),
        (windows, "build", json!(26100.1), "expected u32"),
        (windows, "build", Value::Null, "invalid type: null"),
        (
            windows,
            "os_name",
            json!("Windows 3"),
            r#"OS name "Windows 3" is not in normalize.jsonl"#,
        ),
        (
            windows,
            "os_name",
            json!("Ubuntu"),
            r#"`os_family` is not the family of "Ubuntu", which is "linux""#,
        ),
    ] {
        assert_refused("host_os", &with(row, cell, Some(value)), reason);
    }
    for cell in ["os_family", "name", "os_name"] {
        let reason = format!("missing field `{cell}`");
        assert_refused("host_os", &with(windows, cell, None), &reason);
    }
}

#[test]
fn an_unknown_os_version_is_refused_by_the_build() {
    let repo = Repo::new();
    let row = with(
        &valid_rows("host_os")[0],
        "os_version",
        Some(json!("99H9 LTSC")),
    );
    repo.table("host_os", &[row]);
    // As for `eol.jsonl`, a rule of a source may add it.
    assert_eq!(repo.problems(), [""; 0]);
    let error = repo
        .build("00000000.0", Vec::new(), None)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(
            r#"tables/host_os.jsonl:1: "99H9 LTSC" is not a version of "Windows 11" in normalize.jsonl"#
        ),
        "{error}"
    );
    let rule = json!({"id": "v", "pattern": "x", "grade": "medium",
        "result": {"os_name": "Windows 11", "os_version": "99H9 LTSC"}});
    let rules = [(RuleFile::DhcpVendorClass, rule)];
    repo.pack("00000000.0", converted(&rules), None);
}

#[test]
fn ids_are_unique_across_every_file() {
    let repo = Repo::new();
    let id = |table: &str, id: &str| with(&valid_rows(table)[0], "id", Some(json!(id)));
    repo.table("ssdp", &[id("ssdp", "one")]);
    repo.table("eol", &[id("eol", "two")]);
    repo.table("host_os", &[id("host_os", "one")]);
    repo.table("host_vendor", &[id("host_vendor", "two")]);
    assert_eq!(
        repo.problems(),
        [
            r#"tables/host_os.jsonl:1: id "one" is already used at tables/ssdp.jsonl:1"#,
            r#"tables/host_vendor.jsonl:1: id "two" is already used at tables/eol.jsonl:1"#,
        ]
    );
    repo.table("host_os", &[id("host_os", "two")]);
    repo.table("eol", &[]);
    assert_eq!(
        repo.problems(),
        [r#"tables/host_vendor.jsonl:1: id "two" is already used at tables/host_os.jsonl:1"#]
    );

    // Those of the rules of a source, which only a build sees.
    repo.table("host_vendor", &[id("host_vendor", "oui-1")]);
    let oui = json!({"id": "oui-1", "prefix": "001122", "bits": 24, "vendor": "Apple", "grade": "medium"});
    let error = repo
        .build("00000000.0", converted(&[(RuleFile::Oui, oui)]), None)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(r#"tables/host_vendor.jsonl:1: id "oui-1" is already used at sources/sample rule "rule of oui-1""#),
        "{error}"
    );
}

#[test]
fn two_os_rows_do_not_match_the_same_hosts() {
    let repo = Repo::new();
    let row = |id: &str, name: &str, build: Value, editions: Value| {
        windows_row(id, name, build, editions, "Windows 11")
    };
    let same = "the row at tables/host_os.jsonl:1 has the same `os_family`, `name` and `build`";
    for (first, second, reason) in [
        // No `build` is one value too.
        ((json!(null), json!(null)), (json!(null), json!(null)), same),
        (
            (json!(1), json!(null)),
            (json!(1), json!(null)),
            "neither has `editions`",
        ),
        // One edition in common is enough.
        (
            (json!(1), json!(["Core", "Professional"])),
            (json!(1), json!([" professional ", "Education"])),
            r#"both have the edition "professional""#,
        ),
    ] {
        for name in ["Windows 11", " WINDOWS 11 "] {
            let rows = [
                row("a", "Windows 11", first.0.clone(), first.1.clone()),
                row("b", name, second.0.clone(), second.1.clone()),
            ];
            assert_second_refused(&repo, "host_os", &rows, reason);
        }
    }
    let linux = &valid_rows("host_os")[1];
    let mut again = with(linux, "id", Some(json!("again")));
    again["name"] = json!("ubuntu ");
    assert_second_refused(&repo, "host_os", &[linux.clone(), again.clone()], same);

    // What differs in one of them.
    again["name"] = json!("Ubuntu Core");
    repo.table(
        "host_os",
        &[
            row("a", "Windows 11", json!(null), json!(null)),
            row("b", "Windows 11", json!(1), json!(null)),
            row("c", "Windows 11", json!(1), json!(["Core"])),
            row("d", "Windows 11", json!(1), json!(["Professional"])),
            row("e", "Windows 11", json!(2), json!(["Core"])),
            row("f", "Windows 11 Pro", json!(1), json!(null)),
            linux.clone(),
            again,
        ],
    );
    assert_eq!(repo.problems(), [""; 0]);
}

#[test]
fn editions_need_a_build() {
    let row = windows_row(
        "a",
        "Windows 11",
        Value::Null,
        json!(["Core"]),
        "Windows 11",
    );
    assert_refused("host_os", &row, "`editions` needs a `build`");
}

#[test]
fn a_name_that_starts_a_longer_os_name_needs_builds_that_tell_them_apart() {
    const SHORT: &str = "Windows Server 2012";
    const LONG: &str = "Windows Server 2012 R2";
    let repo = repo_with_names(&[SHORT, LONG]);
    let row = |id: &str, name: &str, build: Value| {
        let os_name = if name.trim().to_lowercase().ends_with("r2") {
            LONG
        } else {
            SHORT
        };
        windows_row(id, name, build, Value::Null, os_name)
    };
    let long = row("long", LONG, json!(9600));
    let short = row("short", SHORT, json!(9200));
    for rows in [
        vec![long.clone(), short.clone()],
        vec![
            row("long", " windows server 2012 r2", json!(9600)),
            short.clone(),
        ],
        // The longer name alone starts no other.
        vec![long.clone()],
        vec![row("long", LONG, Value::Null)],
    ] {
        repo.table("host_os", &rows);
        assert_eq!(repo.problems(), [""; 0], "{rows:#?}");
    }

    let no_row = "which has no row of its own with a `build`";
    let mut of_another = long.clone();
    of_another["os_name"] = json!("Windows 11");
    let another = windows_row("x", "Windows 11", Value::Null, Value::Null, "Windows 11");
    for (first, second, reason) in [
        (
            long.clone(),
            row("short", SHORT, Value::Null),
            "so the row needs a `build`",
        ),
        (another, short.clone(), no_row),
        (row("long", LONG, Value::Null), short.clone(), no_row),
        (of_another, short.clone(), no_row),
        (
            long.clone(),
            row("short", "WINDOWS server 2012 ", json!(9600)),
            "whose row at tables/host_os.jsonl:1 has the same `build` 9600",
        ),
        // A name that is not an OS name, but starts one.
        (
            long.clone(),
            row("short", "Windows Server 20", Value::Null),
            "`name` \"Windows Server 20\" also starts the OS name \"Windows Server 2012 R2\"",
        ),
    ] {
        assert_second_refused(&repo, "host_os", &[first, second], reason);
    }

    // The OS name the row itself gives does not count.
    let start = windows_row("a", "Windows 1", Value::Null, Value::Null, "Windows 11");
    repo.table("host_os", &[start]);
    assert_eq!(repo.problems(), [""; 0]);
}

#[test]
fn empty_files_pass() {
    // As in every repository made for a test.
    let pack = Repo::new().pack("00000000.0", Vec::new(), None);
    for name in ["host_os.jsonl", "host_vendor.jsonl"] {
        assert!(pack.files[name].is_empty(), "{name}");
    }
}

#[test]
fn rows_are_written_in_id_order_without_evidence_and_compared() {
    let changes = |pack: &Pack| -> Value {
        let changes: Value = serde_json::from_slice(&pack.files["changes.json"]).unwrap();
        changes["rules"].clone()
    };
    let repo = Repo::new();
    let row = |id: &str, build: u32| {
        windows_row(id, "Windows 11", json!(build), Value::Null, "Windows 11")
    };
    let vendor = |id: &str, text: &str| json!({"id": id, "match": text, "vendor": "Apple", "evidence": evidence()});
    repo.table("host_os", &[row("os-c", 3), row("os-a", 1), row("os-b", 2)]);
    repo.table("host_vendor", &[vendor("v-b", "B"), vendor("v-a", "A")]);
    let first = repo.pack("20261224.1", Vec::new(), None);
    assert_eq!(
        std::str::from_utf8(&first.files["host_vendor.jsonl"]).unwrap(),
        concat!(
            r#"{"id":"v-a","match":"A","vendor":"Apple"}"#,
            "\n",
            r#"{"id":"v-b","match":"B","vendor":"Apple"}"#,
            "\n"
        )
    );
    assert_eq!(
        std::str::from_utf8(&first.files["host_os.jsonl"])
            .unwrap()
            .lines()
            .next(),
        Some(
            r#"{"id":"os-a","os_family":"windows","name":"Windows 11","build":1,"os_name":"Windows 11"}"#
        )
    );

    repo.table("host_os", &[row("os-a", 1), row("os-b", 4), row("os-d", 3)]);
    repo.table("host_vendor", &[vendor("v-c", "A"), vendor("v-b", "b")]);
    let second = repo.pack("20261224.2", Vec::new(), Some(&first));
    assert_eq!(
        changes(&second),
        json!({"added": ["os-d", "v-c"], "changed": ["os-b", "v-b"], "removed": ["os-c", "v-a"]})
    );
}

/// The order of the rows that match, with rows no table would hold together
/// where the checks refuse them.
#[test]
fn the_reader_of_these_tests_takes_the_rows_in_the_order_of_the_format() {
    let normalize = normalize_rows();
    let row = |os_name: &str, name: &str, build: Value, editions: Value| {
        windows_row(os_name, name, build, editions, os_name)
    };
    let rows = [
        row("name", "Windows 11", Value::Null, Value::Null),
        row("build", "Windows 11", json!(1), Value::Null),
        row("longer", "Windows 11 Pro", Value::Null, Value::Null),
        row("edition", "Windows", json!(1), json!(["Professional"])),
    ];
    for (host, expected) in [
        (windows("Windows 11 Pro", "1", "professional"), "edition"),
        // A host that reports no edition or no build.
        (windows("Windows 11 Pro", "1", ""), "longer"),
        (windows("Windows 11 Pro", "", "Professional"), "longer"),
        (windows("Windows 11 Home", "1.5", "Core"), "build"),
        (windows("Windows 11 Home", "", "Core"), "name"),
        (windows("Windows 11 Home", "2", "Core"), "name"),
    ] {
        assert_eq!(
            os_of(&rows, &normalize, host).map(|(name, _)| name),
            Some(expected.to_owned())
        );
    }
    let linux_row = |parts: Option<u32>| {
        let mut row = json!({"os_family": "linux", "name": "Ubuntu", "os_name": "Ubuntu"});
        if let Some(parts) = parts {
            row["version_parts"] = json!(parts);
        }
        [row]
    };
    for (parts, version, expected) in [
        (Some(2), "24.04.1", Some("24.04")),
        (Some(3), "24.04", Some("24.04")),
        (Some(1), "24.04", None),
        (Some(2), "99.04", None),
        (Some(2), "", None),
        (None, "24.04", None),
    ] {
        assert_eq!(
            os_of(&linux_row(parts), &normalize, linux(" UBUNTU ", version)),
            Some(("Ubuntu".to_owned(), expected.map(str::to_owned))),
            "{parts:?} {version}"
        );
    }
}

/// Asserts what the rows of this repository give a host.
fn assert_os(host: Host<'_>, expected: Option<(&str, Option<&str>)>) {
    let found = os_of(&table("host_os"), &table("normalize"), host);
    assert_eq!(
        found
            .as_ref()
            .map(|(name, version)| (name.as_str(), version.as_deref())),
        expected,
        "{} {:?} {:?}",
        host.name,
        host.version,
        host.edition
    );
}

#[test]
fn this_repositorys_rows_give_every_windows_version_its_build() {
    const LTSC: [&str; 4] = [
        "EnterpriseS",
        "EnterpriseSN",
        "EnterpriseSEval",
        "EnterpriseSNEval",
    ];
    let builds = [
        ("Windows 10", "1507", "10240", Some("1507 LTSC")),
        ("Windows 10", "1511", "10586", None),
        ("Windows 10", "1607", "14393", Some("1607 LTSC")),
        ("Windows 10", "1703", "15063", None),
        ("Windows 10", "1709", "16299", None),
        ("Windows 10", "1803", "17134", None),
        ("Windows 10", "1809", "17763", Some("1809 LTSC")),
        ("Windows 10", "1903", "18362", None),
        ("Windows 10", "1909", "18363", None),
        ("Windows 10", "2004", "19041", None),
        ("Windows 10", "20H2", "19042", None),
        ("Windows 10", "21H1", "19043", None),
        ("Windows 10", "21H2", "19044", Some("21H2 IoT LTSC")),
        ("Windows 10", "22H2", "19045", None),
        ("Windows 11", "21H2", "22000", None),
        ("Windows 11", "22H2", "22621", None),
        ("Windows 11", "23H2", "22631", None),
        ("Windows 11", "24H2", "26100", Some("24H2 IoT LTSC")),
        ("Windows 11", "25H2", "26200", None),
        ("Windows 11", "26H1", "28000", None),
        ("Windows 11", "26H2", "26300", None),
    ];
    for (name, version, build, iot) in builds {
        let product = format!("{name} Enterprise");
        let build = format!("{build}.1");
        for edition in ["Enterprise", "Professional", "Core", "IoTEnterprise", ""] {
            assert_os(
                windows(&product, &build, edition),
                Some((name, Some(version))),
            );
        }
        let Some(iot) = iot else { continue };
        assert_os(
            windows(&product, &build, "IoTEnterpriseS"),
            Some((name, Some(iot))),
        );
        for edition in LTSC {
            let version = format!("{version} LTSC");
            assert_os(
                windows(&product, &build, edition),
                Some((name, Some(&version))),
            );
        }
    }
}

#[test]
fn this_repositorys_rows_give_hosts_their_os() {
    for (host, expected) in [
        (
            windows("Windows 10 Pro", "19045.4170", "Professional"),
            Some(("Windows 10", Some("22H2"))),
        ),
        (
            windows("Windows 10 Enterprise", "19044.1288", "Enterprise"),
            Some(("Windows 10", Some("21H2"))),
        ),
        (
            windows(
                "Windows 10 Enterprise LTSC 2021",
                "19044.1288",
                "EnterpriseS",
            ),
            Some(("Windows 10", Some("21H2 LTSC"))),
        ),
        (
            windows(
                "Windows 10 IoT Enterprise LTSC 2021",
                "19044.1288",
                "IoTEnterpriseS",
            ),
            Some(("Windows 10", Some("21H2 IoT LTSC"))),
        ),
        (
            windows("Windows 11 Pro", "26100.1", "Professional"),
            Some(("Windows 11", Some("24H2"))),
        ),
        (
            windows("Windows 11 Pro", "99999.1", "Professional"),
            Some(("Windows 11", None)),
        ),
        (
            windows("Windows 11 Pro", "", "Professional"),
            Some(("Windows 11", None)),
        ),
        (
            windows(
                "Windows Server 2012 Standard",
                "9200.24000",
                "ServerStandard",
            ),
            Some(("Windows Server 2012", None)),
        ),
        (
            windows(
                "Windows Server 2012 R2 Standard",
                "9600.21000",
                "ServerStandard",
            ),
            Some(("Windows Server 2012 R2", None)),
        ),
        (
            windows("Windows Server 2012 R2 Standard", "", "ServerStandard"),
            None,
        ),
        (
            windows(
                "Windows Server 2016 Datacenter",
                "14393.1",
                "ServerDatacenter",
            ),
            Some(("Windows Server 2016", None)),
        ),
        (
            windows("Windows Server 2019 Standard", "17763.1", "ServerStandard"),
            Some(("Windows Server 2019", None)),
        ),
        (
            windows("Windows Server 2022 Standard", "20348.1", "ServerStandard"),
            Some(("Windows Server 2022", None)),
        ),
        (
            windows("Windows Server 2025 Standard", "26100.1", "ServerStandard"),
            Some(("Windows Server 2025", None)),
        ),
        (windows("Windows 8.1 Pro", "9600.1", "Professional"), None),
        (linux("Ubuntu", "22.04"), Some(("Ubuntu", Some("22.04")))),
        (
            linux("Debian GNU/Linux", "12"),
            Some(("Debian", Some("12"))),
        ),
        // Testing has no `VERSION_ID`.
        (linux("Debian GNU/Linux", ""), Some(("Debian", None))),
        (
            linux("Red Hat Enterprise Linux", "9.4"),
            Some(("Red Hat Enterprise Linux", Some("9"))),
        ),
        (
            linux("Red Hat Enterprise Linux Server", "7.9"),
            Some(("Red Hat Enterprise Linux", Some("7"))),
        ),
        (
            linux("Red Hat Enterprise Linux Workstation", "7.9"),
            Some(("Red Hat Enterprise Linux", Some("7"))),
        ),
        (
            linux("Rocky Linux", "9.4"),
            Some(("Rocky Linux", Some("9"))),
        ),
        (linux("AlmaLinux", "8.10"), Some(("AlmaLinux", Some("8")))),
        (
            linux("Oracle Linux Server", "8.10"),
            Some(("Oracle Linux", Some("8"))),
        ),
        (
            linux("SLES", "15"),
            Some(("SUSE Linux Enterprise Server", Some("15"))),
        ),
        (
            linux("SLES", "15.7"),
            Some(("SUSE Linux Enterprise Server", Some("15.7"))),
        ),
        (
            linux("SLES", "16.0"),
            Some(("SUSE Linux Enterprise Server", Some("16.0"))),
        ),
        (
            linux("Amazon Linux", "2"),
            Some(("Amazon Linux", Some("2"))),
        ),
        (
            linux("Amazon Linux", "2023"),
            Some(("Amazon Linux", Some("2023"))),
        ),
        (linux("Amazon Linux AMI", "2018.03"), None),
        (linux("Fedora Linux", "44"), None),
        // A family is not given the rows of the other.
        (linux("Windows 10", "22H2"), None),
    ] {
        assert_os(host, expected);
    }
}

#[test]
fn every_windows_10_and_11_version_has_a_row_that_gives_it() {
    let rows = table("host_os");
    let given: BTreeSet<_> = rows
        .iter()
        .filter_map(|row| Some((row["os_name"].as_str()?, row.get("os_version")?.as_str()?)))
        .collect();
    let normalize = table("normalize");
    let versions: BTreeSet<_> = normalize
        .iter()
        .filter(|row| row["os_name"] == "Windows 10" || row["os_name"] == "Windows 11")
        .map(|row| {
            (
                row["os_name"].as_str().unwrap(),
                row["value"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(given, versions);
}

#[test]
fn this_repositorys_rows_give_hosts_their_vendor() {
    let rows = table("host_vendor");
    let expected = [
        ("Dell Inc.", "Dell"),
        ("HP", "HP"),
        ("Hewlett-Packard", "HP"),
        ("HPE", "Hewlett Packard Enterprise"),
        ("LENOVO", "Lenovo"),
        ("SAMSUNG ELECTRONICS CO., LTD.", "Samsung"),
        ("LG Electronics", "LG Electronics"),
        ("ASUSTeK COMPUTER INC.", "ASUS"),
        ("Acer", "Acer"),
        ("Micro-Star International Co., Ltd.", "MSI"),
        ("MSI", "MSI"),
        ("Gigabyte Technology Co., Ltd.", "Gigabyte"),
        ("FUJITSU", "Fujitsu"),
        ("Microsoft Corporation", "Microsoft"),
        ("Supermicro", "Supermicro"),
        ("Cisco Systems Inc", "Cisco"),
        ("IBM", "IBM"),
        ("Intel Corporation", "Intel"),
        (" dell inc. ", "Dell"),
    ];
    for (text, vendor) in expected {
        assert_eq!(vendor_of(&rows, text).as_deref(), Some(vendor), "{text}");
    }
    // Every row but the last, which is there for its spaces and case.
    assert_eq!(rows.len(), expected.len() - 1);
    for text in [
        "Dell Inc. PowerEdge",
        "Dell",
        "To Be Filled By O.E.M.",
        "VMware, Inc.",
        "QEMU",
        "",
    ] {
        assert_eq!(vendor_of(&rows, text), None, "{text}");
    }
}
