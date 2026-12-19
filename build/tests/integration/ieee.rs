//! The IEEE registry: rules from the committed copies alone.

use device_catalog_build::{
    catalog::{Catalog, Dropped},
    convert::{Inputs, convert, ieee},
    pack::{Changes, Pack},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    converts::rows,
    repo::{Repo, normalize_rows, source},
};

/// Writes a copy of a list in the form the build writes, rows in order.
fn copy(rows: &[(&str, &str)]) -> String {
    let mut rows = rows.to_vec();
    rows.sort_unstable();
    let mut text = String::from("Assignment,Organization Name\n");
    for (prefix, name) in rows {
        let name = if name.contains([',', '"']) {
            format!("\"{}\"", name.replace('"', "\"\""))
        } else {
            name.to_owned()
        };
        text.push_str(&format!("{prefix},{name}\n"));
    }
    text
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Commits the copies of the three lists as `ieee-ra`.
pub(crate) fn ieee_source(repo: &Repo, mal: &str, mam: &str, mas: &str) {
    let mut description = source("ieee-ra");
    description["version"] = json!("2026-12-18");
    let mut files = Vec::new();
    for (name, text) in [("mam.csv", mam), ("oui.csv", mal), ("oui36.csv", mas)] {
        repo.write(&format!("sources/ieee-ra/files/{name}"), text.as_bytes());
        files.push(json!({"name": name, "sha256": sha256(text.as_bytes())}));
    }
    description["files"] = json!(files);
    repo.source("ieee-ra", &description);
}

pub(crate) const MAL: [(&str, &str); 7] = [
    ("001122", "Apple, Inc."),
    ("0A0B0C", "Private"),
    ("0D0E0F", "IEEE Registration Authority"),
    ("102030", "Unknown Company"),
    ("080030", "Apple Computer"),
    ("080030", "Apple, Inc."),
    ("0001C8", "HP Inc."),
];

/// A repository with the copies above, `0001C8` given a second company of
/// another vendor, and a mapping for each company but one.
pub(crate) fn ieee_repo() -> Repo {
    let repo = Repo::new();
    let mut mal = MAL.to_vec();
    mal.push(("0001C8", "Apple, Inc."));
    ieee_source(
        &repo,
        &copy(&mal),
        &copy(&[("70B3D51", "Apple, Inc.")]),
        &copy(&[("8C1F64AFA", "HP Inc.")]),
    );
    let mut names = normalize_rows();
    names.push(json!({"kind": "vendor", "value": "HP"}));
    repo.table("normalize", &names);
    let map =
        |name: &str, vendor: &str| json!({"source": "ieee-ra", "name": name, "vendor": vendor});
    repo.table(
        "vendor_map",
        &[
            map("Apple, Inc.", "Apple"),
            map("Apple Computer", "Apple"),
            map("HP Inc.", "HP"),
        ],
    );
    repo
}

fn built(repo: &Repo, version: &str, previous: Option<&Pack>) -> (Pack, Vec<Dropped>) {
    let catalog = repo.load();
    let conversion = convert(&catalog, &Inputs::new()).unwrap();
    let built = device_catalog_build::pack::build(
        &catalog,
        conversion,
        version.parse().unwrap(),
        jiff::Timestamp::from_second(crate::repo::BUILT_AT).unwrap(),
        previous,
    )
    .unwrap();
    (Pack::read(&built.pack).unwrap(), built.dropped)
}

#[test]
fn prefixes_of_every_length_become_rules_from_the_copies() {
    let (pack, dropped) = built(&ieee_repo(), "00000000.0", None);
    assert_eq!(
        rows(&pack, "oui.jsonl"),
        [
            json!({"id": "oui-001122", "prefix": "001122", "bits": 24, "vendor": "Apple", "grade": "medium"}),
            json!({"id": "oui-080030", "prefix": "080030", "bits": 24, "vendor": "Apple", "grade": "medium"}),
            json!({"id": "oui-70b3d51", "prefix": "70b3d51", "bits": 28, "vendor": "Apple", "grade": "medium"}),
            json!({"id": "oui-8c1f64afa", "prefix": "8c1f64afa", "bits": 36, "vendor": "HP", "grade": "medium"}),
        ]
    );
    let reasons: Vec<_> = dropped
        .iter()
        .map(|entry| {
            (
                entry.rule.as_str(),
                entry.field.as_deref(),
                entry.reason.as_str(),
            )
        })
        .collect();
    assert_eq!(
        reasons,
        [
            (
                "MA-L 0001C8",
                None,
                r#"the prefix is assigned to ["Apple, Inc.", "HP Inc."], which do not all map to one vendor"#
            ),
            ("MA-L 0A0B0C", None, r#""Private" is not a manufacturer"#),
            (
                "MA-L 0D0E0F",
                None,
                r#""IEEE Registration Authority" is not a manufacturer"#
            ),
            (
                "MA-L 102030",
                None,
                r#"vendor_map.jsonl does not map "Unknown Company""#
            ),
        ]
    );
    assert_eq!(dropped[3].unmapped[0].name, "Unknown Company");
    let manifest = serde_json::to_value(&pack.manifest).unwrap();
    let ieee = &manifest["sources"][0];
    assert_eq!(ieee["name"], "ieee-ra");
    assert_eq!(ieee["version"], "2026-12-18");
    assert_eq!(ieee["files"].as_array().unwrap().len(), 3);
}

#[test]
fn a_copy_that_differs_by_one_character_fails() {
    let repo = ieee_repo();
    let path = repo.path().join("sources/ieee-ra/files/oui.csv");
    let text = std::fs::read_to_string(&path).unwrap();
    repo.write(
        "sources/ieee-ra/files/oui.csv",
        text.replacen("Apple", "Appla", 1).as_bytes(),
    );
    let problems = repo.problems();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].starts_with("sources/ieee-ra/files/oui.csv: its SHA-256 is "));
}

#[test]
fn a_copy_out_of_order_or_form_fails() {
    for mal in [
        "Assignment,Organization Name\n102030,B\n001122,A\n".to_owned(),
        "Assignment,Organization\n001122,A\n".to_owned(),
        "Assignment,Organization Name\n0011,A\n".to_owned(),
        "Assignment,Organization Name\n001122,\" A\"\n".to_owned(),
    ] {
        let repo = Repo::new();
        ieee_source(&repo, &mal, &copy(&[]), &copy(&[]));
        let catalog = repo.load();
        assert!(convert(&catalog, &Inputs::new()).is_err(), "{mal}");
    }
}

#[test]
fn a_renamed_company_changes_the_rule_of_its_prefix() {
    let repo = ieee_repo();
    let (first, _) = built(&repo, "20261218.1", None);
    let mut renamed = MAL.to_vec();
    renamed.push(("0001C8", "Apple, Inc."));
    renamed[0] = ("001122", "HP Inc.");
    ieee_source(
        &repo,
        &copy(&renamed),
        &copy(&[("70B3D51", "Apple, Inc.")]),
        &copy(&[("8C1F64AFA", "HP Inc.")]),
    );
    let (second, _) = built(&repo, "20261218.2", Some(&first));
    let changes: Changes = serde_json::from_slice(&second.files["changes.json"]).unwrap();
    assert_eq!(changes.rules.changed, ["oui-001122"]);
    assert_eq!(changes.rules.added, [""; 0]);
    let row = rows(&second, "oui.jsonl").remove(0);
    assert_eq!(row["vendor"], "HP");
}

/// The first version of the tables: the families, products and vendors the
/// issue asks for at least.
#[test]
fn the_tables_hold_what_the_first_version_needs() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let catalog = Catalog::load(root.as_ref()).unwrap_or_else(|problems| panic!("{problems}"));
    let table = |name: &str| -> Vec<Value> {
        std::fs::read_to_string(format!("{root}/tables/{name}.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    };
    let ua_map = table("ua_map");
    for (field, family) in [
        ("os", "Windows"),
        ("os", "Mac OS X"),
        ("os", "iOS"),
        ("os", "Android"),
        ("os", "Chrome OS"),
        ("os", "Linux"),
        ("os", "Ubuntu"),
        ("os", "Fedora"),
        ("os", "FreeBSD"),
        ("device", "iPhone"),
        ("device", "iPad"),
    ] {
        assert!(
            ua_map.iter().any(|row| row["field"] == field
                && row["family"] == family
                && row["grade"] == "medium"),
            "{field} {family}"
        );
    }
    let products = table("products");
    for name in [
        "Chrome",
        "Chrome Mobile",
        "Edge",
        "Edge Mobile",
        "Firefox",
        "Firefox Mobile",
        "Safari",
        "Mobile Safari",
        "curl",
        "Wget",
    ] {
        assert!(
            products
                .iter()
                .any(|row| row["source"] == "uap-core" && row["name"] == name),
            "{name}"
        );
    }
    let ieee_vendors: std::collections::BTreeSet<_> = table("vendor_map")
        .into_iter()
        .filter(|row| row["source"] == "ieee-ra")
        .map(|row| row["vendor"].as_str().unwrap().to_owned())
        .collect();
    assert!(ieee_vendors.len() >= 200, "{}", ieee_vendors.len());
    // One name for one company, whichever source writes it.
    let vendor_of = |source: &str, name: &str| {
        table("vendor_map")
            .into_iter()
            .find(|row| row["source"] == source && row["name"] == name)
            .map(|row| row["vendor"].clone())
    };
    assert_eq!(vendor_of("ieee-ra", "Apple, Inc."), Some(json!("Apple")));
    assert_eq!(vendor_of("recog", "Apple"), Some(json!("Apple")));
    assert_eq!(
        vendor_of("ieee-ra", "HUAWEI TECHNOLOGIES CO.,LTD"),
        vendor_of("ieee-ra", "Huawei Device Co., Ltd.")
    );

    // The committed copies convert by themselves.
    let source = catalog
        .sources()
        .iter()
        .find(|source| source.name == "ieee-ra")
        .unwrap();
    let converted = ieee::convert(source, catalog.maps()).unwrap();
    assert!(converted.rules.len() > 10_000, "{}", converted.rules.len());
    for prefix in ["MA-L 080030", "MA-L 0001C8"] {
        let entry = converted
            .dropped
            .iter()
            .find(|entry| entry.rule == prefix)
            .unwrap();
        assert!(
            entry.reason.starts_with("the prefix is assigned to "),
            "{}",
            entry.reason
        );
    }
}

/// The leading IEEE companies, grouped before they were ranked: the seven
/// brands whose names were all unmapped, the names kept apart from them,
/// and names that join an existing vendor as a variant of one of its names.
#[test]
fn the_leading_ieee_companies_map_to_one_vendor_each() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let catalog = Catalog::load(root.as_ref()).unwrap_or_else(|problems| panic!("{problems}"));
    let table = |name: &str| -> Vec<Value> {
        std::fs::read_to_string(format!("{root}/tables/{name}.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    };
    let vendor_map = table("vendor_map");
    let vendor_of = |name: &str| {
        vendor_map
            .iter()
            .find(|row| row["source"] == "ieee-ra" && row["name"] == name)
            .map(|row| row["vendor"].as_str().unwrap().to_owned())
    };
    let vendors: Vec<_> = table("normalize")
        .into_iter()
        .filter(|row| row["kind"] == "vendor")
        .map(|row| row["value"].as_str().unwrap().to_owned())
        .collect();

    // Every name that begins with the brand, and no other, maps to it.
    for (vendor, names, example) in [
        (
            "Panasonic",
            29,
            "Panasonic Corporation AVC Networks Company",
        ),
        ("Bosch", 31, "Robert Bosch GmbH, VT-ATMO"),
        (
            "Hitachi",
            33,
            "Hitachi Ltd, Semiconductor & Integrated Circuits Gr",
        ),
        ("Honeywell", 21, "Honeywell Co., Ltd. (KOREA)"),
        ("AUMOVIO", 11, "AUMOVIO Systems, Inc."),
        ("Philips", 18, "N.V. PHILIPS INDUSTRIAL ACTIVITIES"),
        ("Kyocera", 6, "KYOCERA CORPORATION"),
    ] {
        assert!(vendors.iter().any(|value| value == vendor), "{vendor}");
        let mapped = vendor_map
            .iter()
            .filter(|row| row["source"] == "ieee-ra" && row["vendor"] == vendor)
            .count();
        assert_eq!(mapped, names, "{vendor}");
        assert_eq!(vendor_of(example).as_deref(), Some(vendor), "{example}");
    }
    for name in [
        "Bosch Rexroth AG",
        "Robert Bosch Elektronikai Kft.",
        "Panasonic Automotive Systems Co.,Ltd",
        "Hitachi Energy Switzerland Ltd",
        "Philips Lighting BV",
        "Kyocera AVX Components (Timisoara) SRL",
    ] {
        assert!(vendor_of(name).is_some(), "{name}");
    }
    // A separate company sharing the word, Maxell, a joint company with LG,
    // and names in which the brand follows another company's name.
    for name in [
        "HITACHI ZOSEN CORPORATION",
        "HITACHI Maxell Ltd.",
        "Hitachi Maxell, Ltd., Optronics Division",
        "Hitachi-LG Data Storage Korea, Inc",
        "HITACHI-LG DATA STORAGE INC",
        "China Hualu Panasonic AVC Networks Co., LTD.",
        "TeraDiode / Panasonic",
        "Casio Hitachi Mobile Communications Co., Ltd.",
        "Mitubishi Hitachi Power Systems Industries Co., Ltd.",
        "Qingdao Hisense Hitachi Air-conditioning Systems Co.,Ltd.",
        "YAMATAKE-HONEYWELL CO., LTD.",
        "SECURITE COMMUNICATIONS / HONEYWELL",
        "robert juliat",
        // Words of its own after another company's name.
        "Siemens Energy Global GmbH & Co. KG",
        "D-LINK SYSTEMS, INC.",
        "Nokia Bell Labs",
        "NXP (China) Management Ltd.",
    ] {
        assert_eq!(vendor_of(name), None, "{name}");
    }

    // Variants of an existing vendor's names: whitespace, text in
    // parentheses, a legal form, a place, or a division after a comma.
    for (name, vendor) in [
        (
            "Sichuan\u{a0}AI-Link\u{a0}Technology\u{a0}Co.,\u{a0}Ltd.",
            "AI-Link",
        ),
        ("Lenovo (Beijing) Co., Ltd.", "Lenovo"),
        ("D-Link \u{ff08}Shanghai\u{ff09}Limited Corp.", "D-Link"),
        ("COMPAL ELECTRONICS, INC.", "Compal"),
        ("ABB Switzerland Ltd", "ABB"),
        ("Sercomm Japan Corporation", "Sercomm"),
        ("Siemens Canada Limited", "Siemens"),
        ("XIAMEN YEALINK NETWORK TECHNOLOGY CO.,LTD", "Yealink"),
        ("T&W Electronics Company", "T&W Electronics"),
        ("Ericsson, EAB/RWI/K", "Ericsson"),
        ("Tenda Technology Co., Ltd.", "Tenda"),
        (
            "Cloud Network Technology (Samoa) Limited",
            "Cloud Network Technology Singapore",
        ),
        ("NXP France Semiconductors France", "NXP"),
        ("NXP India Private Limited", "NXP"),
        ("FLEXTRONICS TECHNOLOGIES (INDIA) PVT LTD", "Flex"),
        ("FLEXTRONICS TECHNOLOGIES MEXICO", "Flex"),
        // "Nokia Shanghai Bell Co., Ltd." with the place left out.
        ("Nokia Bell N.V.", "Nokia"),
        // Whitespace inside the name set aside.
        ("Alps Alpine", "Alps Alpine"),
        ("Qingdao HaierTechnology Co.,Ltd", "Haier"),
        ("NECMagnusCommunications", "NEC"),
        // A place put in front of the name.
        (
            "Baltic Latvian Universal Electronics LLC",
            "Universal Electronics",
        ),
    ] {
        assert_eq!(vendor_of(name).as_deref(), Some(vendor), "{name}");
    }

    // The committed copies give the newly covered prefixes medium rules
    // with ids from the prefix, and no longer drop them.
    let source = catalog
        .sources()
        .iter()
        .find(|source| source.name == "ieee-ra")
        .unwrap();
    let converted = ieee::convert(source, catalog.maps()).unwrap();
    for (rule, prefix, bits, vendor) in [
        ("MA-L 001EAE", "001eae", 24, "AUMOVIO"),
        ("MA-L 000F12", "000f12", 24, "Panasonic"),
        ("MA-L 000087", "000087", 24, "Hitachi"),
        ("MA-L 00026C", "00026c", 24, "Philips"),
        ("MA-L 001460", "001460", 24, "Kyocera"),
        ("MA-M 381F263", "381f263", 28, "Bosch"),
        ("MA-M 28F537A", "28f537a", 28, "Honeywell"),
        ("MA-M 04585D5", "04585d5", 28, "Sercomm"),
        ("MA-S 70B3D5652", "70b3d5652", 36, "Bosch"),
        ("MA-S 70B3D5EC8", "70b3d5ec8", 36, "Panasonic"),
        ("MA-L 0CCDB4", "0ccdb4", 24, "AI-Link"),
        ("MA-L C83A35", "c83a35", 24, "Tenda"),
        ("MA-L 00198F", "00198f", 24, "Nokia"),
        ("MA-L 000A08", "000a08", 24, "Alps Alpine"),
        ("MA-L 0439CB", "0439cb", 24, "Haier"),
        ("MA-L CCB691", "ccb691", 24, "NEC"),
        ("MA-L C095DA", "c095da", 24, "NXP"),
        ("MA-L FC55DC", "fc55dc", 24, "Universal Electronics"),
    ] {
        let found = converted
            .rules
            .iter()
            .find(|found| found.name == rule)
            .unwrap_or_else(|| panic!("{rule}"));
        assert_eq!(
            serde_json::to_value(&found.rule).unwrap(),
            json!({
                "id": format!("oui-{prefix}"),
                "prefix": prefix,
                "bits": bits,
                "vendor": vendor,
                "grade": "medium",
            }),
            "{rule}"
        );
        assert!(
            !converted.dropped.iter().any(|entry| entry.rule == rule),
            "{rule}"
        );
    }
    // Names kept apart are still reported as unmapped, and the names that
    // are not manufacturers still give no rule.
    let unmapped: Vec<_> = converted
        .dropped
        .iter()
        .flat_map(|entry| &entry.unmapped)
        .map(|unmapped| unmapped.name.as_str())
        .collect();
    assert!(unmapped.contains(&"HITACHI ZOSEN CORPORATION"));
    assert!(!unmapped.contains(&"AUMOVIO Systems, Inc."));
    for (rule, reason) in [
        ("MA-L 000101", "\"Private\" is not a manufacturer"),
        (
            "MA-L 001BC5",
            "\"IEEE Registration Authority\" is not a manufacturer",
        ),
    ] {
        let entry = converted
            .dropped
            .iter()
            .find(|entry| entry.rule == rule)
            .unwrap_or_else(|| panic!("{rule}"));
        assert_eq!(entry.reason, reason);
    }
}
