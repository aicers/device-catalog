//! endoflife.date: the end of support rows made of the committed copies,
//! and what the weekly update takes from its API.

use std::{collections::BTreeMap, fs, path::Path};

use device_catalog_build::{
    catalog::Dropped,
    convert::{Inputs, convert, endoflife},
    pack::{Built, Pack},
    rows::RuleFile,
    update::{Latest, Updated, update},
};
use jiff::Timestamp;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::{
    checks::with,
    converts::rows,
    repo::{BUILT_AT, Repo, converted, evidence, source},
};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");

/// The releases of each product: a name and an end of support.
type Products = BTreeMap<&'static str, Vec<(String, Option<String>)>>;

/// Releases as endoflife.date gave them on 2026-12-24, one for each case.
fn products() -> Products {
    let product = |releases: &[(&str, &str)]| {
        releases
            .iter()
            .map(|(name, eol)| {
                let eol = (!eol.is_empty()).then(|| (*eol).to_owned());
                ((*name).to_owned(), eol)
            })
            .collect()
    };
    BTreeMap::from([
        (
            "windows",
            product(&[
                ("11-24h2-iot-lts", "2034-10-10"),
                ("11-24h2-e-lts", "2029-10-09"),
                ("11-24h2-e", "2027-10-12"),
                ("11-24h2-w", "2026-10-13"),
                ("10-22h2", "2025-10-14"),
                ("10-21h2-iot-lts", "2032-01-13"),
                ("10-21h2-e-lts", "2027-01-12"),
                ("10-21h2-e", "2024-06-11"),
                ("10-21h2-w", "2023-06-13"),
                ("10-1809-e-lts", "2029-01-09"),
                ("10-1507-iot", "2020-11-10"),
                ("10-1507-e-lts", "2025-10-14"),
                ("10-1507", "2017-05-09"),
                ("7-sp1", "2020-01-14"),
                ("5-sp3", "2014-04-08"),
            ]),
        ),
        (
            "windows-server",
            product(&[
                ("23h2-ac", "2026-05-12"),
                ("1809-sac", "2020-11-10"),
                ("2012-r2", "2023-10-10"),
                ("2003-sp2", "2015-07-14"),
                ("2003-sp1", "2009-04-14"),
                ("2003", "2007-04-10"),
                ("2000", "2010-07-13"),
            ]),
        ),
        ("macos", product(&[("15", ""), ("14", "2026-09-14")])),
        (
            "ubuntu",
            product(&[
                ("24.04", "2029-05-31"),
                ("20.04", "2025-05-31"),
                ("13.10", "2014-07-17"),
                ("6.04", "2011-06-01"),
            ]),
        ),
        (
            "debian",
            product(&[
                ("10", "2024-06-30"),
                ("7", "2018-05-31"),
                ("3.1", "2008-03-31"),
            ]),
        ),
        (
            "freebsd",
            product(&[("12", "2023-12-31"), ("12.0", "2020-02-29")]),
        ),
        (
            "rhel",
            product(&[("10", "2035-05-31"), ("7", "2024-06-30")]),
        ),
        ("rocky-linux", product(&[("9", "2032-05-31")])),
        ("almalinux", product(&[("9", "2032-05-31")])),
        ("oracle-linux", product(&[("8", "2029-07-31")])),
        (
            "sles",
            product(&[
                ("16.0", "2027-11-30"),
                ("15.7", "2031-07-31"),
                ("15.0", "2019-12-31"),
                ("12.0", "2016-06-30"),
            ]),
        ),
        (
            "amazon-linux",
            product(&[
                ("2023", "2029-06-30"),
                ("2018.03", "2023-12-31"),
                ("2", "2026-06-30"),
            ]),
        ),
    ])
}

/// Sets the end of support of a release, or adds it.
fn set(products: &mut Products, product: &str, release: &str, eol: Option<&str>) {
    let releases = products.get_mut(product).unwrap();
    releases.retain(|(name, _)| name != release);
    releases.push((release.to_owned(), eol.map(str::to_owned)));
}

/// Commits the copies of the products as `endoflife-date`.
fn commit(repo: &Repo, products: &Products) {
    let mut files = Vec::new();
    for (product, releases) in products {
        let mut releases = releases.clone();
        releases.sort_unstable();
        let text: String = releases
            .iter()
            .map(|(release, eol)| match eol {
                Some(eol) => format!("{{\"release\":\"{release}\",\"eol\":\"{eol}\"}}\n"),
                None => format!("{{\"release\":\"{release}\"}}\n"),
            })
            .collect();
        let name = format!("{product}.jsonl");
        repo.write(
            &format!("sources/endoflife-date/files/{name}"),
            text.as_bytes(),
        );
        let sha256: String = Sha256::digest(text.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        files.push(json!({"name": name, "sha256": sha256}));
    }
    let mut description = source("endoflife-date");
    description["version"] = json!("2026-12-22");
    description["files"] = json!(files);
    repo.source("endoflife-date", &description);
}

/// The rows of a table of this repository.
fn table(name: &str) -> Vec<Value> {
    fs::read_to_string(format!("{ROOT}/tables/{name}.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// A repository with the copies above, and this repository's names and
/// `eol_map.jsonl`.
fn eol_repo(products: &Products) -> Repo {
    let repo = Repo::new();
    commit(&repo, products);
    repo.table("normalize", &table("normalize"));
    repo.table("eol_map", &table("eol_map"));
    repo
}

/// Versions the rules of a source give. `normalize.jsonl` does not have
/// them.
const RULE_VERSIONS: [(&str, &str); 7] = [
    ("Ubuntu", "6.04"),
    ("Debian", "10.0"),
    ("Debian", "10.1"),
    ("Debian", "7.8"),
    ("Debian", "100.1"),
    ("Debian", "3.1"),
    ("FreeBSD", "12.0"),
];

fn try_build(repo: &Repo, version: &str, previous: Option<&Pack>) -> anyhow::Result<Built> {
    let rules: Vec<_> = RULE_VERSIONS
        .iter()
        .map(|(name, version)| {
            let rule = json!({"id": format!("{name} {version}"), "pattern": "x", "grade": "medium",
                "result": {"os_name": name, "os_version": version}});
            (RuleFile::DhcpVendorClass, rule)
        })
        .collect();
    let catalog = repo.load();
    let mut conversion = convert(&catalog, &Inputs::new())?;
    conversion.converted.extend(converted(&rules));
    device_catalog_build::pack::build(
        &catalog,
        conversion,
        version.parse().unwrap(),
        Timestamp::from_second(BUILT_AT).unwrap(),
        previous,
    )
}

fn built(repo: &Repo) -> (Pack, Vec<Dropped>) {
    let built = try_build(repo, "00000000.0", None).unwrap_or_else(|error| panic!("{error:#}"));
    (Pack::read(&built.pack).unwrap(), built.dropped)
}

fn error_of(repo: &Repo) -> String {
    format!(
        "{:#}",
        try_build(repo, "00000000.0", None).map(drop).unwrap_err()
    )
}

/// The end of support days of a pack, by name and version.
fn days(pack: &Pack) -> BTreeMap<(String, Option<String>), String> {
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    rows(pack, "eol.jsonl")
        .iter()
        .map(|row| {
            let version = row.get("os_version").map(text);
            ((text(&row["os_name"]), version), text(&row["eol"]))
        })
        .collect()
}

fn day(pack: &Pack, name: &str, version: Option<&str>) -> Option<String> {
    days(pack)
        .get(&(name.to_owned(), version.map(str::to_owned)))
        .cloned()
}

/// The reasons a release is in the dropped list for.
fn reasons<'a>(dropped: &'a [Dropped], rule: &str) -> Vec<&'a str> {
    dropped
        .iter()
        .filter(|entry| entry.source == "endoflife-date" && entry.rule == rule)
        .map(|entry| entry.reason.as_str())
        .collect()
}

#[test]
fn releases_become_the_latest_day_of_each_name_and_version() {
    let (pack, dropped) = built(&eol_repo(&products()));
    let expected = [
        ("AlmaLinux", Some("9"), "2032-05-31"),
        ("Amazon Linux", Some("2"), "2026-06-30"),
        ("Amazon Linux", Some("2023"), "2029-06-30"),
        ("Debian", Some("10"), "2024-06-30"),
        ("Debian", Some("10.0"), "2024-06-30"),
        ("Debian", Some("10.1"), "2024-06-30"),
        ("Debian", Some("3.1"), "2008-03-31"),
        ("Debian", Some("7.8"), "2018-05-31"),
        // The day of its own branch, not that of `12`.
        ("FreeBSD", Some("12.0"), "2020-02-29"),
        ("Oracle Linux", Some("8"), "2029-07-31"),
        ("Red Hat Enterprise Linux", Some("10"), "2035-05-31"),
        ("Red Hat Enterprise Linux", Some("7"), "2024-06-30"),
        ("Rocky Linux", Some("9"), "2032-05-31"),
        // The first releases, `12.0` and `15.0` of the source, and one of a
        // name the source and the pack write alike.
        ("SUSE Linux Enterprise Server", Some("12"), "2016-06-30"),
        ("SUSE Linux Enterprise Server", Some("15"), "2019-12-31"),
        ("SUSE Linux Enterprise Server", Some("15.7"), "2031-07-31"),
        ("SUSE Linux Enterprise Server", Some("16.0"), "2027-11-30"),
        ("Ubuntu", Some("20.04"), "2025-05-31"),
        ("Ubuntu", Some("24.04"), "2029-05-31"),
        ("Ubuntu", Some("6.04"), "2011-06-01"),
        // Not the days of the releases of long-term servicing. `10-1507-iot`
        // is none of those.
        ("Windows 10", Some("1507"), "2020-11-10"),
        ("Windows 10", Some("1507 LTSC"), "2025-10-14"),
        ("Windows 10", Some("1809 LTSC"), "2029-01-09"),
        ("Windows 10", Some("21H2"), "2024-06-11"),
        ("Windows 10", Some("21H2 IoT LTSC"), "2032-01-13"),
        ("Windows 10", Some("21H2 LTSC"), "2027-01-12"),
        ("Windows 10", Some("22H2"), "2025-10-14"),
        ("Windows 11", Some("24H2"), "2027-10-12"),
        ("Windows 11", Some("24H2 IoT LTSC"), "2034-10-10"),
        ("Windows 11", Some("24H2 LTSC"), "2029-10-09"),
        ("Windows 7", None, "2020-01-14"),
        ("Windows Server 2003", None, "2015-07-14"),
        ("Windows Server 2012 R2", None, "2023-10-10"),
        ("Windows XP", None, "2014-04-08"),
        ("macOS", Some("14"), "2026-09-14"),
    ];
    let expected: BTreeMap<_, _> = expected
        .into_iter()
        .map(|(name, version, eol)| {
            (
                (name.to_owned(), version.map(str::to_owned)),
                eol.to_owned(),
            )
        })
        .collect();
    assert_eq!(days(&pack), expected);
    // The `id` is of the name and version alone.
    let ids: Vec<_> = rows(&pack, "eol.jsonl")
        .iter()
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .collect();
    assert!(ids.contains(&"endoflife-date-windows-10/21H2".to_owned()));
    assert!(ids.contains(&"endoflife-date-windows-7".to_owned()));

    // What gives no row is listed, but not what the table says is not taken.
    assert_eq!(
        reasons(&dropped, "ubuntu 13.10"),
        [r#""13.10" is not a version of "Ubuntu" in normalize.jsonl"#]
    );
    assert_eq!(
        reasons(&dropped, "macos 15"),
        [r#"the source gives no day the support of version "15" of "macOS" ends"#]
    );
    assert_eq!(reasons(&dropped, "freebsd 12").len(), 1);
    assert_eq!(dropped.len(), 3, "{dropped:#?}");

    let sources = pack.manifest.sources;
    assert_eq!(sources[0].name, "endoflife-date");
    assert_eq!(sources[0].files.len(), endoflife::PRODUCTS.len());
}

#[test]
fn one_release_without_a_day_leaves_its_version_without_a_row() {
    let mut products = products();
    set(&mut products, "windows", "10-21h2-e", None);
    set(&mut products, "windows", "11-24h2-e-lts", None);
    let (pack, dropped) = built(&eol_repo(&products));
    assert_eq!(day(&pack, "Windows 10", Some("21H2")), None);
    assert!(day(&pack, "Windows 10", Some("22H2")).is_some());
    // The releases of long-term servicing are versions of their own.
    assert!(day(&pack, "Windows 10", Some("21H2 LTSC")).is_some());
    assert_eq!(day(&pack, "Windows 11", Some("24H2 LTSC")), None);
    assert!(day(&pack, "Windows 11", Some("24H2")).is_some());
    assert_eq!(
        reasons(&dropped, "windows 10-21h2-e"),
        [r#"the source gives no day the support of version "21H2" of "Windows 10" ends"#]
    );
    assert_eq!(
        reasons(&dropped, "windows 10-21h2-w"),
        [r#""windows 10-21h2-e", also version "21H2" of "Windows 10", has no day"#]
    );
}

#[test]
fn a_new_long_term_servicing_release_leaves_the_day_of_the_version() {
    let before = built(&eol_repo(&products())).0;
    let mut products = products();
    let added = [
        (
            "10-22h2-e-lts",
            r#""22h2 LTSC" is not a version of "Windows 10""#,
        ),
        (
            "10-22h2-iot-lts",
            r#""22h2 IoT LTSC" is not a version of "Windows 10""#,
        ),
        ("11-24h2-lts", ""),
        (
            "11-27h2-e-lts",
            r#""27h2 LTSC" is not a version of "Windows 11""#,
        ),
    ];
    for (release, _) in added {
        set(&mut products, "windows", release, Some("2045-01-01"));
    }
    let (pack, dropped) = built(&eol_repo(&products));
    for (name, version) in [("Windows 10", "22H2"), ("Windows 11", "24H2")] {
        let day = |pack| day(pack, name, Some(version));
        assert!(day(&pack).is_some());
        assert_eq!(day(&pack), day(&before), "{name} {version}");
    }
    for (release, reason) in added {
        let reasons = reasons(&dropped, &format!("windows {release}"));
        if reason.is_empty() {
            assert!(reasons.is_empty(), "{release}: {reasons:?}");
        } else {
            assert_eq!(reasons, [format!("{reason} in normalize.jsonl")]);
        }
    }
    // One of a version the pack has gives that its day.
    assert_eq!(
        day(&pack, "Windows 11", Some("24H2 LTSC")).as_deref(),
        Some("2045-01-01")
    );
}

#[test]
fn a_new_release_becomes_a_row_or_is_listed() {
    let mut products = products();
    for (product, release) in [
        ("windows", "11-23h2-new-edition"),
        ("windows", "11-39h1-e"),
        ("windows", "12-39h1-e"),
        ("windows-server", "2039"),
        ("windows-server", "39h2-ac"),
        ("macos", "39"),
        ("debian", "39"),
        ("debian", "forky"),
    ] {
        set(&mut products, product, release, Some("2045-01-01"));
    }
    let (pack, dropped) = built(&eol_repo(&products));
    assert_eq!(
        day(&pack, "Windows 11", Some("23H2")).as_deref(),
        Some("2045-01-01")
    );
    for (release, reason) in [
        ("windows 11-39h1-e", "is not a version of \"Windows 11\""),
        ("windows 12-39h1-e", "eol_map.jsonl does not map it"),
        ("windows-server 2039", "eol_map.jsonl does not map it"),
        ("macos 39", "is not a version of \"macOS\""),
        ("debian 39", "is not a version of \"Debian\""),
        ("debian forky", "is not a version of \"Debian\""),
    ] {
        let [found] = reasons(&dropped, release)[..] else {
            panic!("{release}: {dropped:#?}")
        };
        assert!(found.contains(reason), "{release}: {found}");
    }
    assert!(reasons(&dropped, "windows-server 39h2-ac").is_empty());
}

#[test]
fn a_hand_written_row_takes_the_place_of_one_from_the_source() {
    let repo = eol_repo(&products());
    let row = |id: &str, name: &str, version: Option<&str>, eol: &str| {
        let mut row = json!({"id": id, "os_name": name, "eol": eol, "evidence": evidence()});
        if let Some(version) = version {
            row["os_version"] = json!(version);
        }
        row
    };
    repo.table(
        "eol",
        &[
            row("by-hand", "Debian", Some("10.1"), "2030-01-01"),
            row("by-hand-7", "Windows 7", None, "2030-01-01"),
        ],
    );
    let (pack, dropped) = built(&repo);
    assert_eq!(
        day(&pack, "Debian", Some("10.0")).as_deref(),
        Some("2024-06-30")
    );
    for (name, version) in [("Debian", Some("10.1")), ("Windows 7", None)] {
        assert_eq!(day(&pack, name, version).as_deref(), Some("2030-01-01"));
    }
    assert_eq!(
        reasons(&dropped, "debian 10"),
        [r#"version "10.1" of "Debian" has a hand-written row at tables/eol.jsonl:1"#]
    );
    assert_eq!(
        reasons(&dropped, "windows 7-sp1"),
        [r#""Windows 7" without a version has a hand-written row at tables/eol.jsonl:2"#]
    );

    // An unknown version is dropped from the source, but refused by hand.
    repo.table(
        "eol",
        &[row("by-hand", "Ubuntu", Some("13.10"), "2014-07-17")],
    );
    let error = error_of(&repo);
    assert!(
        error.contains(
            r#"tables/eol.jsonl:1: "13.10" is not a version of "Ubuntu" in normalize.jsonl"#
        ),
        "{error}"
    );
}

#[test]
fn a_row_without_a_version_must_have_the_day_of_every_version() {
    let row =
        |eol: &str| json!({"id": "all", "os_name": "macOS", "eol": eol, "evidence": evidence()});
    let repo = eol_repo(&products());
    // `macOS` has one version with a day here, `14`.
    repo.table("eol", &[row("2026-09-14")]);
    built(&repo);
    repo.table("eol", &[row("2026-09-15")]);
    assert_eq!(repo.problems(), [""; 0]);
    let error = error_of(&repo);
    assert!(
        error.contains(r#"tables/eol.jsonl:1: a row without a version is for every version, but its `eol` "2026-09-15" is not the "2026-09-14" of version "14" of "macOS" at sources/endoflife-date end of support of "macOS" version "14""#),
        "{error}"
    );

    // A version of a name whose row from the source has none.
    let mut names = table("normalize");
    names.push(json!({"kind": "os_version", "value": "SP0", "os_name": "Windows 7"}));
    repo.table("normalize", &names);
    repo.table(
        "eol",
        &[
            json!({"id": "sp0", "os_name": "Windows 7", "os_version": "SP0",
            "eol": "2013-04-09", "evidence": evidence()}),
        ],
    );
    let error = error_of(&repo);
    assert!(
        error.contains(r#"sources/endoflife-date end of support of "Windows 7": a row without a version is for every version"#),
        "{error}"
    );

    // Hand-written rows alone are refused without a build.
    let version = |eol: &str| {
        json!({"id": "one", "os_name": "macOS", "os_version": "13", "eol": eol,
        "evidence": evidence()})
    };
    repo.table("eol", &[row("2025-09-15"), version("2025-09-14")]);
    let problems = repo.problems();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].starts_with("tables/eol.jsonl:1: a row without a version"),
        "{problems:?}"
    );
    repo.table("eol", &[row("2025-09-15"), version("2025-09-15")]);
    assert_eq!(repo.problems(), [""; 0]);
}

#[test]
fn a_new_day_changes_the_row_and_not_its_id() {
    let mut products = products();
    let repo = eol_repo(&products);
    let first = try_build(&repo, "20261222.1", None).unwrap().pack;
    assert_eq!(first, try_build(&repo, "20261222.1", None).unwrap().pack);
    let first = Pack::read(&first).unwrap();
    set(&mut products, "windows", "11-24h2-e", Some("2027-11-01"));
    commit(&repo, &products);
    let second = try_build(&repo, "20261222.2", Some(&first)).unwrap().pack;
    let changes: Value =
        serde_json::from_slice(&Pack::read(&second).unwrap().files["changes.json"]).unwrap();
    assert_eq!(
        changes["rules"],
        json!({"added": [], "changed": ["endoflife-date-windows-11/24H2"], "removed": []})
    );
}

#[test]
fn mapping_rows_are_checked() {
    let row = json!({"source": "endoflife-date", "product": "debian", "release": "(\\d+)",
        "os_name": "Debian", "minor_versions": true});
    for (cell, value, reason) in [
        (
            "source",
            json!("other"),
            "source \"other\" is not in sources/",
        ),
        (
            "product",
            json!("tvos"),
            "product \"tvos\" is not one the build takes",
        ),
        (
            "os_name",
            json!("Nothing"),
            "OS name \"Nothing\" is not in normalize.jsonl",
        ),
        ("os_name", Value::Null, "invalid type: null"),
        ("release", json!(""), "`release` is empty"),
        ("release", json!("(\\d+"), "`release` does not compile"),
        ("release", json!("a)|(b"), "`release` does not compile"),
        (
            "release",
            json!("(\\d)(\\d)"),
            "more than one capture group",
        ),
        (
            "release",
            json!("\\d+"),
            "`minor_versions` needs a capture group",
        ),
        ("minor_versions", json!("yes"), "invalid type: string"),
        ("os_version", json!("10"), "unknown field `os_version`"),
    ] {
        let repo = eol_repo(&products());
        let mut row = row.clone();
        row[cell] = value;
        repo.table("eol_map", &[row.clone()]);
        let problems = repo.problems();
        assert!(
            problems
                .iter()
                .any(|problem| problem.starts_with("tables/eol_map.jsonl:1: ")
                    && problem.contains(reason)),
            "{row}: {problems:?}"
        );
    }
    let repo = eol_repo(&products());
    let mut unnamed = row.clone();
    unnamed.as_object_mut().unwrap().remove("os_name");
    repo.table("eol_map", &[unnamed]);
    assert!(repo.problems()[0].contains("a version needs an `os_name`"));

    let suffixed = |suffix: Value| {
        json!({"source": "endoflife-date", "product": "windows", "release": "10-(.+)-lts",
            "os_name": "Windows 10", "version_suffix": suffix})
    };
    for (changed, reason) in [
        (suffixed(json!(" LTSC")), None),
        (suffixed(Value::Null), Some("invalid type: null")),
        (suffixed(json!("")), Some("`version_suffix` is blank")),
        (suffixed(json!(" ")), Some("`version_suffix` is blank")),
        (
            with(
                &suffixed(json!(" LTSC")),
                "release",
                Some(json!("10-.+-lts")),
            ),
            Some("`version_suffix` needs a capture group"),
        ),
        (
            with(&suffixed(json!(" LTSC")), "os_name", None),
            Some("a version needs an `os_name`"),
        ),
        (
            with(
                &suffixed(json!(" LTSC")),
                "minor_versions",
                Some(json!(false)),
            ),
            Some("`version_suffix` and `minor_versions` do not go together"),
        ),
    ] {
        repo.table("eol_map", std::slice::from_ref(&changed));
        let problems = repo.problems();
        match reason {
            None => assert_eq!(problems, [""; 0]),
            Some(reason) => assert!(
                problems.len() == 1
                    && problems[0].starts_with("tables/eol_map.jsonl:1: ")
                    && problems[0].contains(reason),
                "{changed}: {problems:?}"
            ),
        }
    }
    repo.table("eol_map", &[row.clone(), row]);
    assert!(repo.problems()[0].contains("is already mapped at tables/eol_map.jsonl:1"));
}

#[test]
fn a_copy_missing_or_of_another_form_fails_the_build() {
    let mut without = products();
    without.remove("macos");
    let error = error_of(&eol_repo(&without));
    assert!(error.contains("macos.jsonl is not listed"), "{error}");

    let mut other = products();
    other.insert("tvos", vec![("1".to_owned(), None)]);
    let error = error_of(&eol_repo(&other));
    assert!(
        error.contains("tvos.jsonl is not of a product the build takes"),
        "{error}"
    );

    for (release, eol, reason) in [
        ("16", Some("soon"), "not a date"),
        ("1 6", None, "has whitespace"),
    ] {
        let mut broken = products();
        set(&mut broken, "macos", release, eol);
        let error = error_of(&eol_repo(&broken));
        assert!(error.contains(reason), "{error}");
    }
    let mut twice = products();
    let releases = twice.get_mut("macos").unwrap();
    releases.push(releases[0].clone());
    let error = error_of(&eol_repo(&twice));
    assert!(error.contains("not in name order, each once"), "{error}");
}

/// Writes a product as the API gives it, with cells the build does not
/// read; `noise` changes those.
fn download(dir: &Path, product: &str, releases: &[(String, Option<String>)], noise: &str) {
    let releases: Vec<_> = releases
        .iter()
        .map(|(name, eol)| {
            json!({"name": name, "label": format!("{name} {noise}"), "eolFrom": eol,
                "isEol": false, "eoasFrom": "2001-01-01", "eoesFrom": "2099-12-31",
                "latest": {"name": noise, "link": null}})
        })
        .collect();
    let value = json!({"schema_version": "1.2.1", "generated_at": noise,
        "result": {"name": product, "label": noise, "releases": releases}});
    fs::write(dir.join(format!("{product}.json")), value.to_string()).unwrap();
}

fn latest(products: &Products, noise: &str) -> (TempDir, Latest) {
    let dir = tempfile::tempdir().unwrap();
    for (product, releases) in products {
        download(dir.path(), product, releases, noise);
    }
    let latest = Latest {
        endoflife: Some(dir.path().to_owned()),
        date: "2026-12-28".to_owned(),
        ..Latest::default()
    };
    (dir, latest)
}

fn run(repo: &Repo, latest: &Latest) -> anyhow::Result<Option<Updated>> {
    let cache = tempfile::tempdir().unwrap();
    update(repo.path(), repo.path(), cache.path(), latest)
}

/// The files of the source, by name.
fn files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let base = root.join("sources/endoflife-date");
    let mut files = BTreeMap::from([(
        "source.json".to_owned(),
        fs::read(base.join("source.json")).unwrap(),
    )]);
    for entry in fs::read_dir(base.join("files")).unwrap() {
        let entry = entry.unwrap();
        files.insert(
            entry.file_name().into_string().unwrap(),
            fs::read(entry.path()).unwrap(),
        );
    }
    files
}

#[test]
fn values_the_copies_leave_out_change_nothing() {
    let repo = eol_repo(&products());
    let before = files(repo.path());
    let mut reversed = products();
    for releases in reversed.values_mut() {
        releases.reverse();
    }
    let (_dir, latest) = latest(&reversed, "something new");
    assert!(run(&repo, &latest).unwrap().is_none());
    assert_eq!(files(repo.path()), before);
}

#[test]
fn new_days_and_releases_are_proposed_and_unknown_ones_listed() {
    let repo = eol_repo(&products());
    let mut new = products();
    set(&mut new, "windows", "11-24h2-iot-lts", Some("2035-01-01"));
    set(&mut new, "windows", "12-39h1-e", Some("2045-01-01"));
    set(&mut new, "windows", "11-39h1-e-lts", Some("2045-01-01"));
    set(&mut new, "rhel", "11", Some("2039-05-31"));
    set(&mut new, "macos", "13", Some("2025-09-15"));
    set(&mut new, "macos", "39", None);
    let (_dir, latest) = latest(&new, "");
    let updated = run(&repo, &latest).unwrap().unwrap();
    assert_eq!(
        updated.paths,
        [
            "sources/endoflife-date/files/macos.jsonl",
            "sources/endoflife-date/files/rhel.jsonl",
            "sources/endoflife-date/files/windows.jsonl",
            "sources/endoflife-date/source.json",
        ]
    );
    let copy = String::from_utf8(files(repo.path())["windows.jsonl"].clone()).unwrap();
    assert!(
        copy.contains("{\"release\":\"11-24h2-iot-lts\",\"eol\":\"2035-01-01\"}\n"),
        "{copy}"
    );
    assert!(!copy.contains("2099"), "{copy}");
    let summary = &updated.summary;
    for line in [
        "| `endoflife-date` | `2026-12-22` | `2026-12-28` |",
        "- `endoflife-date` `windows`: 판 15개 → 17개, 2개 더해짐, 0개 없어짐, 1개의 지원 종료일이 바뀜",
        "- `endoflife-date` `macos`: 판 2개 → 4개, 2개 더해짐, 0개 없어짐, 0개의 지원 종료일이 바뀜",
        "- `endoflife-date` `rhel`: 판 2개 → 3개, 1개 더해짐, 0개 없어짐, 0개의 지원 종료일이 바뀜",
        "| `eol.jsonl` | 1 | 1 | 0 |",
    ] {
        assert!(summary.contains(line), "{line}\n{summary}");
    }
    // Only what is new, in its own section: not `ubuntu 13.10`, which
    // `main` does not know either.
    let start = summary.find("## 새로 모르는 버전이 된 판").unwrap();
    let section = summary[start..].split("\n## ").next().unwrap();
    assert!(
        section.contains(
            "```text\nendoflife-date\teol_map.jsonl\twindows 12-39h1-e\nendoflife-date\tnormalize.jsonl\tmacos 39\nendoflife-date\tnormalize.jsonl\trhel 11\nendoflife-date\tnormalize.jsonl\twindows 11-39h1-e-lts\n```"
        ),
        "{section}"
    );
    assert!(!summary.contains("ubuntu 13.10"), "{summary}");
    assert!(
        summary.contains("## 새로 대응이 없어진 이름\n\n없음"),
        "{summary}"
    );
}

#[test]
fn a_product_not_whole_fails_and_writes_nothing() {
    let mut products = products();
    // Ten releases, of which nine may be left.
    products.insert(
        "ubuntu",
        (10..20)
            .map(|year| (format!("{year}.04"), Some(format!("20{year}-04-30"))))
            .collect(),
    );
    let repo = eol_repo(&products);
    let before = files(repo.path());
    let fails = |change: &dyn Fn(&Path), reason: &str| {
        let mut moved = products.clone();
        // Changes that would be written if the rest were whole.
        set(&mut moved, "debian", "10", Some("2025-01-01"));
        let (dir, latest) = latest(&moved, "");
        change(dir.path());
        let error = format!("{:#}", run(&repo, &latest).map(drop).unwrap_err());
        assert!(error.contains(reason), "{reason}: {error}");
        assert_eq!(files(repo.path()), before);
    };
    let write =
        |text: &'static str| move |dir: &Path| fs::write(dir.join("ubuntu.json"), text).unwrap();
    fails(
        &|dir| fs::remove_file(dir.join("windows-server.json")).unwrap(),
        "windows-server.json",
    );
    // One of the products of Linux too.
    fails(
        &|dir| fs::remove_file(dir.join("rocky-linux.json")).unwrap(),
        "rocky-linux.json",
    );
    fails(
        &|dir| download(dir, "sles", &products["sles"][..3], ""),
        "the product sles has 3 releases, under 90% of the 4",
    );
    fails(
        &|dir| download(dir, "ubuntu", &products["ubuntu"][..8], ""),
        "the product ubuntu has 8 releases, under 90% of the 10",
    );
    fails(
        &|dir| download(dir, "ubuntu", &[], ""),
        "it has no releases",
    );
    fails(&write("<html>"), "does not have the form of the API");
    fails(
        &write(r#"{"result": {"name": "ubuntu", "releases": [{"name": "24.04"}]}}"#),
        "missing field `eolFrom`",
    );
    fails(
        &write(
            r#"{"result": {"name": "ubuntu", "releases": [{"name": "24.04", "eolFrom": true}]}}"#,
        ),
        "does not have the form of the API",
    );
    fails(
        &write(
            r#"{"result": {"name": "ubuntu", "releases": [{"name": "24.04", "eolFrom": "2029"}]}}"#,
        ),
        "not a date",
    );
    fails(
        &write(
            r#"{"result": {"name": "debian", "releases": [{"name": "24.04", "eolFrom": null}]}}"#,
        ),
        "it is of \"debian\", not \"ubuntu\"",
    );

    let (_dir, mut none) = latest(&products, "");
    none.endoflife = None;
    assert!(run(&repo, &none).is_err());

    // Nine of ten are enough.
    let mut fewer = products.clone();
    fewer.get_mut("ubuntu").unwrap().pop();
    let (_dir, latest) = latest(&fewer, "");
    assert!(run(&repo, &latest).unwrap().is_some());
}

#[test]
fn an_open_update_is_left_as_it_is_or_goes_back_to_main() {
    let main = eol_repo(&products());
    let branch = eol_repo(&products());
    let cache = tempfile::tempdir().unwrap();
    let propose =
        |latest: &Latest| update(main.path(), branch.path(), cache.path(), latest).unwrap();
    let mut moved = products();
    set(&mut moved, "debian", "10", Some("2025-01-01"));
    let (_dir, first) = latest(&moved, "");
    assert!(propose(&first).is_some());
    let proposed = files(branch.path());
    assert_ne!(proposed, files(main.path()));

    // The same a week later keeps the candidate and its date.
    let (_dir, mut again) = latest(&moved, "a week later");
    again.date = "2027-01-04".to_owned();
    assert!(propose(&again).is_none());
    assert_eq!(files(branch.path()), proposed);

    // The source takes the change back.
    let (_dir, mut back) = latest(&products(), "");
    back.date = "2027-01-04".to_owned();
    let updated = propose(&back).unwrap();
    assert_eq!(
        updated.paths,
        [
            "sources/endoflife-date/files/debian.jsonl",
            "sources/endoflife-date/source.json"
        ]
    );
    let (now, main) = (files(branch.path()), files(main.path()));
    assert_eq!(now["debian.jsonl"], main["debian.jsonl"]);
    let description = |bytes: &[u8]| -> Value { serde_json::from_slice(bytes).unwrap() };
    assert_eq!(
        description(&now["source.json"]),
        description(&main["source.json"])
    );
    assert!(!updated.summary.contains("`endoflife-date` |"));
}

/// This repository's own copies and tables. The weekly update moves the
/// copies, so only what no update may break is checked.
#[test]
fn the_committed_copies_give_rows() {
    let products: Vec<_> = endoflife::PRODUCTS.map(endoflife::copy_file).to_vec();
    let base = Path::new(ROOT).join("sources/endoflife-date");
    let repo = eol_repo(&self::products());
    for file in products.iter().map(|name| format!("files/{name}")).chain([
        "source.json".to_owned(),
        "NOTICE".to_owned(),
        "LICENSE".to_owned(),
    ]) {
        repo.write(
            &format!("sources/endoflife-date/{file}"),
            &fs::read(base.join(&file)).unwrap(),
        );
    }
    repo.table("eol", &table("eol"));
    let (pack, _) = built(&repo);
    let versioned = [
        "Windows 10",
        "Windows 11",
        "macOS",
        "Ubuntu",
        "Debian",
        "FreeBSD",
        "Red Hat Enterprise Linux",
        "Rocky Linux",
        "AlmaLinux",
        "Oracle Linux",
        "SUSE Linux Enterprise Server",
        "Amazon Linux",
    ];
    for name in versioned {
        assert_eq!(day(&pack, name, None), None, "{name}");
        assert!(days(&pack).keys().any(|(row, _)| row == name), "{name}");
    }
    for name in [
        "Windows XP",
        "Windows Vista",
        "Windows 7",
        "Windows 8",
        "Windows 8.1",
        "Windows Server 2003",
        "Windows Server 2008",
        "Windows Server 2008 R2",
        "Windows Server 2012",
        "Windows Server 2012 R2",
        "Windows Server 2016",
        "Windows Server 2019",
        "Windows Server 2022",
        "Windows Server 2025",
    ] {
        assert!(day(&pack, name, None).is_some(), "{name}");
    }
    let notice = String::from_utf8(pack.files["NOTICE"].clone()).unwrap();
    assert!(notice.contains("Copyright 2020 endoflife.date contributors"));
    assert!(notice.contains("Permission is hereby granted, free of charge"));
}
