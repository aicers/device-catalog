//! What the checks accept and refuse.

use device_catalog_build::{
    catalog::Catalog,
    rows::{Rule, RuleFile},
};
use serde_json::{Value, json};

use crate::repo::{Repo, converted, normalize_rows, source, valid_rows};

const RULE_TABLES: [&str; 6] = ["dhcp", "syn", "ssdp", "mdns", "roles", "ua_map"];

/// Returns `row` with the cell set, or taken out when `value` is `None`.
pub(crate) fn with(row: &Value, cell: &str, value: Option<Value>) -> Value {
    let mut row = row.clone();
    let cells = row.as_object_mut().unwrap();
    match value {
        Some(value) => cells.insert(cell.to_owned(), value),
        None => cells.remove(cell),
    };
    row
}

/// Asserts that `row`, put on the second line of the table, is refused for
/// `reason` with the table and that line named.
pub(crate) fn assert_refused(table: &str, row: &Value, reason: &str) {
    let repo = Repo::new();
    let mut first = valid_rows(table)[0].clone();
    if let Some(id) = first.get_mut("id") {
        *id = json!("first");
    } else {
        first["name"] = json!("first");
    }
    repo.table(table, &[first, row.clone()]);
    let problems = repo.problems();
    let place = format!("tables/{table}.jsonl:2: ");
    assert!(
        problems
            .iter()
            .any(|problem| problem.starts_with(&place) && problem.contains(reason)),
        "{row}\nexpected {reason:?}, got {problems:#?}"
    );
}

#[test]
fn this_repository_passes() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    Catalog::load(root.as_ref()).unwrap_or_else(|problems| panic!("{problems}"));
}

#[test]
fn valid_rows_of_every_table_pass() {
    let repo = Repo::new();
    for table in RULE_TABLES
        .iter()
        .chain(&["products", "eol", "host_os", "host_vendor"])
    {
        repo.table(table, &valid_rows(table));
    }
    assert_eq!(repo.problems(), [""; 0]);
}

#[test]
fn rows_of_another_form_are_refused() {
    for table in RULE_TABLES {
        let row = &valid_rows(table)[0];
        assert_refused(table, &with(row, "grade", None), "missing field `grade`");
        assert_refused(
            table,
            &with(row, "extra", Some(json!(1))),
            "unknown field `extra`",
        );
        assert_refused(table, &json!([]), "");
    }
    let dhcp = &valid_rows("dhcp")[0];
    for (cell, value, reason) in [
        ("param_req_list", json!([256]), "expected u8"),
        ("param_req_list", json!([]), "is empty"),
        ("client_arch", json!([65536]), "expected u16"),
        ("client_arch", json!([]), "is empty"),
        ("client_id_type", json!("1"), "expected u8"),
        ("class_id", Value::Null, "invalid type: null"),
        ("class_id", json!(""), "`class_id` is empty"),
        ("ip_ttl", json!(63), "64, 128 or 255"),
        ("id", json!(""), "`id` is empty"),
    ] {
        assert_refused("dhcp", &with(dhcp, cell, Some(value)), reason);
    }
    let syn = &valid_rows("syn")[0];
    for (cell, value, reason) in [
        ("ttl", json!(100), "64, 128 or 255"),
        ("window", json!(65536), "expected u16"),
        ("options", json!([300]), "expected u8"),
        ("df", json!(1), "expected a boolean"),
    ] {
        assert_refused("syn", &with(syn, cell, Some(value)), reason);
    }
    let [service, txt] = valid_rows("mdns").try_into().unwrap();
    assert_refused(
        "mdns",
        &with(&service, "service", None),
        "one of `service` and `txt_key`",
    );
    assert_refused("mdns", &with(&txt, "pattern", None), "go together");
    assert_refused(
        "mdns",
        &with(&service, "pattern", Some(json!("x"))),
        "go together",
    );

    let role = json!({"id": "r", "role": "printer", "grade": "low", "evidence": valid_rows("roles")[0]["evidence"]});
    assert_refused("roles", &role, "at least one condition");
    for (cell, value, reason) in [
        ("any_service", json!([]), "`any_service` is empty"),
        (
            "all_services",
            json!([{"port": 0, "proto": "tcp"}]),
            "port 0",
        ),
        (
            "all_services",
            json!([{"port": 1, "proto": "sctp"}]),
            "unknown variant `sctp`",
        ),
        ("any_mdns_service", json!([]), "`any_mdns_service` is empty"),
    ] {
        assert_refused("roles", &with(&role, cell, Some(value)), reason);
    }
}

#[test]
fn os_versions_of_user_agents_are_checked() {
    let rows = valid_rows("ua_map");
    let [os, device, major, ..] = &rows[..] else {
        panic!("too few rows")
    };
    let only_os = "`os_major` and `os_minor` are only for a rule whose `field` is `os`";
    for (row, cell, value, reason) in [
        (os, "os_minor", json!("0"), "`os_minor` needs an `os_major`"),
        (os, "os_minor", json!(""), "`os_minor` needs an `os_major`"),
        (os, "os_major", json!(""), "`os_major` is empty"),
        (device, "os_major", json!("11"), only_os),
        (device, "os_minor", json!(""), only_os),
        (os, "os_major", json!(11), "expected a string"),
        (os, "os_major", Value::Null, "invalid type: null"),
        (major, "os_minor", Value::Null, "invalid type: null"),
    ] {
        assert_refused("ua_map", &with(row, cell, Some(value)), reason);
    }
}

#[test]
fn end_of_support_rows_are_checked() {
    let row = &valid_rows("eol")[0];
    for (cell, value, reason) in [
        ("id", json!(""), "`id` is empty"),
        ("id", json!(" "), "`id` is empty"),
        (
            "id",
            json!("first"),
            r#"id "first" is already used at tables/eol.jsonl:1"#,
        ),
        (
            "os_name",
            json!("Debian"),
            r#"OS name "Debian" is not in normalize.jsonl"#,
        ),
        ("os_version", Value::Null, "invalid type: null"),
        (
            "eol",
            json!("2029-02-29"),
            r#"`eol` "2029-02-29" is not a date (YYYY-MM-DD)"#,
        ),
        ("eol", json!("20290531"), "is not a date"),
        ("eol", json!("2029-05"), "is not a date"),
        ("eol", json!("2029-05-31T00:00:00"), "is not a date"),
        ("eol", json!("-002029-05-31"), "is not a date"),
        ("grade", json!("high"), "unknown field `grade`"),
        (
            "evidence",
            json!([["document", "https://example.com"]]),
            "`evidence` does not have the JSON form",
        ),
    ] {
        assert_refused("eol", &with(row, cell, Some(value)), reason);
    }
    for cell in ["os_name", "eol"] {
        assert_refused(
            "eol",
            &with(row, cell, None),
            &format!("missing field `{cell}`"),
        );
    }
}

#[test]
fn an_os_has_one_end_of_support_row_for_each_version_and_one_without() {
    let repo = Repo::new();
    let mut rows = valid_rows("eol");
    rows.extend(
        valid_rows("eol")
            .iter()
            .zip(["eol-3", "eol-4"])
            .map(|(row, id)| with(row, "id", Some(json!(id)))),
    );
    repo.table("eol", &rows);
    assert_eq!(
        repo.problems(),
        [
            r#"tables/eol.jsonl:3: version "24.04" of "Ubuntu" already has a row at tables/eol.jsonl:1"#,
            r#"tables/eol.jsonl:4: "Ubuntu" without a version already has a row at tables/eol.jsonl:2"#,
        ]
    );
}

#[test]
fn an_end_of_support_row_takes_no_id_of_a_rule() {
    let repo = Repo::new();
    repo.table("dhcp", &valid_rows("dhcp"));
    let row = |id: &str| with(&valid_rows("eol")[0], "id", Some(json!(id)));
    repo.table("eol", &[row("dhcp-2")]);
    assert_eq!(
        repo.problems(),
        [r#"tables/eol.jsonl:1: id "dhcp-2" is already used at tables/dhcp.jsonl:2"#]
    );

    // Nor that of a rule of a source, which only a build sees.
    repo.table("eol", &[row("oui-1")]);
    let oui = json!({"id": "oui-1", "prefix": "001122", "bits": 24, "vendor": "Apple", "grade": "medium"});
    let error = repo
        .build("00000000.0", converted(&[(RuleFile::Oui, oui)]), None)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(r#"tables/eol.jsonl:1: id "oui-1" is already used at sources/sample rule "rule of oui-1""#),
        "{error}"
    );
}

#[test]
fn an_end_of_support_row_may_have_a_version_only_a_source_rule_gives() {
    let repo = Repo::new();
    let row = with(&valid_rows("eol")[0], "os_version", Some(json!("22.04")));
    repo.table("eol", &[row]);
    // The check has no source rules, so it cannot tell.
    assert_eq!(repo.problems(), [""; 0]);

    let error = repo
        .build("00000000.0", Vec::new(), None)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(
            r#"tables/eol.jsonl:1: "22.04" is not a version of "Ubuntu" in normalize.jsonl"#
        ),
        "{error}"
    );

    let rule = |os_name: &str| {
        json!({"id": "v", "pattern": "x", "grade": "medium",
            "result": {"os_name": os_name, "os_version": "22.04"}})
    };
    // The version of another OS name is not one of this.
    let other = converted(&[(RuleFile::DhcpVendorClass, rule("Windows 11"))]);
    assert!(repo.build("00000000.0", other, None).is_err());
    let ubuntu = converted(&[(RuleFile::DhcpVendorClass, rule("Ubuntu"))]);
    let pack = repo.pack("00000000.0", ubuntu, None);
    let text = std::str::from_utf8(&pack.files["eol.jsonl"]).unwrap();
    assert!(text.contains(r#""os_version":"22.04""#), "{text}");
}

/// Service names that would never match what REview compares them with.
const BAD_SERVICES: [&str; 13] = [
    "",
    "_IPP._tcp",
    "_ipp._TCP",
    "_ipp._tcp.local",
    "_ipp._tcp.local.",
    "_ipp._tcp.",
    "ipp._tcp",
    "_ipp",
    "_ipp._sctp",
    "__ipp._tcp",
    "_-ipp._tcp",
    "_ip--p._tcp",
    "_123._tcp",
];

#[test]
fn service_names_must_have_their_form() {
    let service = &valid_rows("mdns")[0];
    let role = &valid_rows("roles")[2];
    for name in BAD_SERVICES {
        assert_refused(
            "mdns",
            &with(service, "service", Some(json!(name))),
            &format!("`service` is {name:?}: a service name is `_<name>._tcp` or `_<name>._udp`"),
        );
        assert_refused(
            "roles",
            &with(role, "any_mdns_service", Some(json!(["_ipp._tcp", name]))),
            &format!("`any_mdns_service` has {name:?}: a service name is"),
        );
    }
    for name in [
        "_ipp._tcp",
        "_pdl-datastream._tcp",
        "_googlecast._tcp",
        "_x1._udp",
        "_a._udp",
    ] {
        let repo = Repo::new();
        repo.table("mdns", &[with(service, "service", Some(json!(name)))]);
        repo.table(
            "roles",
            &[with(role, "any_mdns_service", Some(json!([name])))],
        );
        assert_eq!(repo.problems(), [""; 0], "{name}");
    }
}

#[test]
fn values_in_another_json_form_are_refused() {
    for (table, cell, value) in [
        ("dhcp", "result", json!(["server"])),
        ("dhcp", "grade", json!({"low": null})),
        ("dhcp", "evidence", json!([["capture", "2026-12-18", "VM"]])),
        ("roles", "role", json!({"printer": null})),
        ("roles", "any_service", json!([[80, "tcp"]])),
    ] {
        let row = with(&valid_rows(table)[0], cell, Some(value));
        assert_refused(
            table,
            &row,
            &format!("`{cell}` does not have the JSON form"),
        );
    }
    // The cells in the order the format lists them, without their names.
    let row = json!(["sample", "x", "openbsd:openssh"]);
    assert_refused("products", &row, "not a JSON object");
    let evidence = &valid_rows("ssdp")[0]["evidence"];
    let row = json!(["s", "x", {"os_family": "linux"}, "low", evidence]);
    assert_refused("ssdp", &row, "not a JSON object");

    let repo = Repo::new();
    let mut description = source("other");
    description["version"] = json!("2026-12-18");
    description["files"] = json!([["a.csv", "00"]]);
    repo.source("other", &description);
    assert_eq!(
        repo.problems(),
        ["sources/other/source.json: `files` does not have the JSON form of the format"]
    );
}

#[test]
fn values_outside_the_vocabulary_are_refused() {
    for (table, cell, value) in [
        ("dhcp", "grade", json!("certain")),
        ("dhcp", "result", json!({"device_type": "router"})),
        ("dhcp", "result", json!({"os_family": "solaris"})),
        ("roles", "role", json!("shared_ip_owner")),
        ("ua_map", "field", json!("user_agent")),
    ] {
        let row = with(&valid_rows(table)[0], cell, Some(value));
        assert_refused(table, &row, "unknown variant");
    }
}

#[test]
fn repeated_ids_are_refused_across_files() {
    let repo = Repo::new();
    let ssdp = with(&valid_rows("ssdp")[0], "id", Some(json!("dhcp-2")));
    repo.table("dhcp", &valid_rows("dhcp"));
    repo.table("ssdp", &[ssdp]);
    assert_eq!(
        repo.problems(),
        [r#"tables/ssdp.jsonl:1: id "dhcp-2" is already used at tables/dhcp.jsonl:2"#]
    );

    // A source rule against a hand-written one.
    repo.table("ssdp", &[]);
    let oui = json!({"id": "dhcp-1", "prefix": "001122", "bits": 24, "vendor": "Apple", "grade": "medium"});
    let error = repo
        .build("00000000.0", converted(&[(RuleFile::Oui, oui)]), None)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(r#"sources/sample rule "rule of dhcp-1": id "dhcp-1" is already used at tables/dhcp.jsonl:1"#),
        "{error}"
    );
}

#[test]
fn hand_written_rules_need_an_id_and_evidence() {
    for table in RULE_TABLES
        .into_iter()
        .chain(["eol", "host_os", "host_vendor"])
    {
        let row = &valid_rows(table)[0];
        assert_refused(table, &with(row, "id", None), "missing field `id`");
        assert_refused(table, &with(row, "evidence", None), "needs `evidence`");
        assert_refused(
            table,
            &with(row, "evidence", Some(json!([]))),
            "needs `evidence`",
        );
        for (evidence, reason) in [
            (
                json!({"kind": "capture", "date": "2026-12-18"}),
                "missing field `device`",
            ),
            (
                json!({"kind": "capture", "device": "VM"}),
                "missing field `date`",
            ),
            (
                json!({"kind": "capture", "date": "2026-02-30", "device": "VM"}),
                "is not a date",
            ),
            (
                json!({"kind": "capture", "date": "20261218", "device": "VM"}),
                "is not a date",
            ),
            (
                json!({"kind": "capture", "date": "2026-12-18", "device": " "}),
                "names no device",
            ),
            (
                json!({"kind": "source_rule", "source": "sample"}),
                "missing field `rule`",
            ),
            (
                json!({"kind": "source_rule", "source": "sample", "rule": ""}),
                "names no source rule",
            ),
            (
                json!({"kind": "source_rule", "source": "p0f", "rule": "x"}),
                "is not in sources/",
            ),
            (json!({"kind": "document"}), "missing field `url`"),
            (
                json!({"kind": "document", "url": "http://example.com/spec"}),
                "is not an https address",
            ),
            (
                json!({"kind": "document", "url": "https://example.com/a spec"}),
                "is not an https address",
            ),
            (
                json!({"kind": "document", "url": "https://"}),
                "is not an https address",
            ),
            (
                json!({"kind": "document", "url": "https://example.com", "title": "x"}),
                "unknown field `title`",
            ),
            (
                json!({"kind": "rumor", "url": "https://example.com"}),
                "unknown variant `rumor`",
            ),
        ] {
            assert_refused(
                table,
                &with(row, "evidence", Some(json!([evidence]))),
                reason,
            );
        }
    }
}

#[test]
fn rules_that_produce_nothing_are_refused() {
    for table in ["dhcp", "syn", "ssdp", "mdns", "ua_map"] {
        let row = &valid_rows(table)[0];
        assert_refused(
            table,
            &with(row, "result", Some(json!({}))),
            "produces nothing",
        );
        assert_refused(table, &with(row, "result", None), "missing field `result`");
    }

    let repo = Repo::new();
    let refusal = |file, row| {
        repo.build("00000000.0", converted(&[(file, row)]), None)
            .unwrap_err()
            .to_string()
    };
    let nothing = json!({"id": "s", "pattern": "x", "result": {}, "grade": "low"});
    assert!(refusal(RuleFile::Ssh, nothing.clone()).contains("produces nothing"));
    assert!(refusal(RuleFile::DhcpVendorClass, nothing.clone()).contains("produces nothing"));
    let neither = with(&nothing, "result", None);
    assert!(refusal(RuleFile::Ssh, neither).contains("one of `result` and `product`"));
}

#[test]
fn source_only_files_take_rows_without_a_result() {
    let repo = Repo::new();
    let rules = [
        (
            RuleFile::Oui,
            json!({"id": "o24", "prefix": "00aabb", "bits": 24, "vendor": "Apple", "grade": "medium"}),
        ),
        (
            RuleFile::Oui,
            json!({"id": "o28", "prefix": "00aabbc", "bits": 28, "vendor": "Apple", "grade": "medium"}),
        ),
        (
            RuleFile::Oui,
            json!({"id": "o36", "prefix": "00aabbccd", "bits": 36, "vendor": "Apple", "grade": "medium"}),
        ),
        (
            RuleFile::DhcpVendorClass,
            json!({"id": "v", "pattern": "(?i)^ubuntu", "result": {"os_name": "Ubuntu"}, "grade": "medium"}),
        ),
        (
            RuleFile::Ssh,
            json!({"id": "s1", "pattern": "^OpenSSH_(.*)", "product": "openbsd:openssh", "version_group": 1, "grade": "medium"}),
        ),
        (
            RuleFile::Ssh,
            json!({"id": "s2", "pattern": "x", "product": "openbsd:openssh", "result": {}, "grade": "medium"}),
        ),
        (
            RuleFile::Ssh,
            json!({"id": "s3", "pattern": "Ubuntu", "result": {"os_family": "linux"}, "grade": "medium"}),
        ),
    ];
    repo.table("roles", &valid_rows("roles"));
    let pack = repo.pack("00000000.0", converted(&rules), None);
    let count = |name: &str| {
        pack.files[name]
            .split_inclusive(|byte| *byte == b'\n')
            .count()
    };
    assert_eq!(count("oui.jsonl"), 3);
    assert_eq!(count("dhcp_vendor_class.jsonl"), 1);
    assert_eq!(count("ssh.jsonl"), 3);
    assert_eq!(count("roles.jsonl"), 4);
}

#[test]
fn malformed_source_rules_are_refused() {
    let oui = |prefix: &str, bits: u8| {
        (
            RuleFile::Oui,
            json!({"id": "o", "prefix": prefix, "bits": bits, "vendor": "Apple", "grade": "medium"}),
        )
    };
    let ssh = |cells: Value| {
        let mut row = json!({"id": "s", "pattern": "^a(b)", "grade": "medium"});
        row.as_object_mut()
            .unwrap()
            .extend(cells.as_object().unwrap().clone());
        (RuleFile::Ssh, row)
    };
    let repo = Repo::new();
    for (rule, reason) in [
        (oui("00AABB", 24), "lowercase hexadecimal"),
        (oui("00:aa", 24), "lowercase hexadecimal"),
        (oui("00aabb", 28), "lowercase hexadecimal"),
        (
            ssh(json!({"product": "openbsd:openssh", "version_group": 2})),
            "not a capture group",
        ),
        (
            ssh(json!({"product": "openbsd:openssh", "version_group": 0})),
            "not a capture group",
        ),
        (
            ssh(json!({"result": {"vendor": "Apple"}, "version_group": 1})),
            "only for a rule with a `product`",
        ),
        (
            ssh(json!({"product": "openbsd:opensmtpd"})),
            r#"product "openbsd:opensmtpd" is not in normalize.jsonl"#,
        ),
        (
            ssh(json!({"result": {"vendor": "Acme"}})),
            r#"vendor "Acme" is not in normalize.jsonl"#,
        ),
    ] {
        let error = repo
            .build("00000000.0", converted(&[rule]), None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("sources/sample rule"), "{error}");
        assert!(error.contains(reason), "expected {reason:?}, got {error}");
    }
    let bits = br#"{"id":"o","prefix":"00aabbcc","bits":32,"vendor":"Apple","grade":"low"}"#;
    assert!(Rule::parse(RuleFile::Oui, bits).is_err());
}

#[test]
fn names_outside_the_normalize_table_are_refused() {
    for (result, reason) in [
        (
            json!({"os_name": "Debian"}),
            r#"OS name "Debian" is not in normalize.jsonl"#,
        ),
        (
            json!({"vendor": "Acme"}),
            r#"vendor "Acme" is not in normalize.jsonl"#,
        ),
        (
            json!({"os_name": "Ubuntu", "os_family": "bsd"}),
            r#"not the family of "Ubuntu", which is "linux""#,
        ),
        (
            json!({"os_version": "24.04"}),
            "`os_version` needs an `os_name`",
        ),
        (
            json!({"os_name": "Windows 11", "os_version": "24.04"}),
            r#""24.04" is not a version of "Windows 11""#,
        ),
    ] {
        for table in ["dhcp", "syn", "ssdp", "mdns", "ua_map"] {
            let row = with(&valid_rows(table)[0], "result", Some(result.clone()));
            assert_refused(table, &row, reason);
        }
    }
    let row = with(&valid_rows("products")[0], "product", Some(json!("a:b")));
    assert_refused(
        "products",
        &row,
        r#"product "a:b" is not in normalize.jsonl"#,
    );
}

#[test]
fn mapping_rows_outside_the_normalize_table_are_refused() {
    let vendors = [
        json!({"source": "sample", "name": "Apple", "vendor": "Apple"}),
        json!({"source": "sample", "name": "Acme Corp.", "vendor": "Acme"}),
    ];
    let oses = [
        json!({"source": "sample", "os.vendor": "Ubuntu", "os.product": "Linux", "os_family": "linux",
            "os_name": "Ubuntu"}),
        json!({"source": "sample", "os.vendor": "Debian", "os.product": "Linux", "os_family": "linux",
            "os_name": "Debian"}),
    ];
    for (table, rows, reason) in [
        (
            "vendor_map",
            &vendors,
            r#"vendor "Acme" is not in normalize.jsonl"#,
        ),
        (
            "os_map",
            &oses,
            r#"OS name "Debian" is not in normalize.jsonl"#,
        ),
    ] {
        let repo = Repo::new();
        repo.table(table, &rows[..1]);
        assert_eq!(repo.problems(), [""; 0], "{table}");
        repo.table(table, rows);
        let problems = repo.problems();
        let problem = format!("tables/{table}.jsonl:2: {reason}");
        assert!(
            problems.iter().any(|found| found.starts_with(&problem)),
            "expected {problem:?}, got {problems:#?}"
        );
    }
}

#[test]
fn hand_written_patterns_must_compile() {
    for (table, cell) in [
        ("dhcp", "class_id"),
        ("ssdp", "pattern"),
        ("mdns", "pattern"),
        ("roles", "dhcp_vendor_class"),
    ] {
        let rows = valid_rows(table);
        let row = rows.iter().find(|row| row.get(cell).is_some()).unwrap();
        let row = with(row, cell, Some(json!("(?=ahead)")));
        assert_refused(
            table,
            &row,
            &format!("`{cell}` does not compile: look-around"),
        );
    }
}

#[test]
fn normalize_rows_are_checked() {
    let families = normalize_rows();
    let line = families.len() + 1;
    for (row, reason) in [
        (
            json!({"kind": "os_name", "value": "Debian"}),
            "`family` is required",
        ),
        (
            json!({"kind": "os_version", "value": "12"}),
            "`os_name` is required",
        ),
        (
            json!({"kind": "os_version", "value": "12", "os_name": "Debian"}),
            r#"OS name "Debian" is not in"#,
        ),
        (
            json!({"kind": "vendor", "value": "HP", "family": "linux"}),
            "`family` is required on an `os_name` row and only there",
        ),
        (
            json!({"kind": "vendor", "value": "HP", "os_name": "Ubuntu"}),
            "`os_name` is required on an `os_version` row and only there",
        ),
        (
            json!({"kind": "vendor", "value": "Apple"}),
            "is already defined at",
        ),
        (
            json!({"kind": "os_family", "value": "linux", "display": "Linux"}),
            "is already defined at",
        ),
        (
            json!({"kind": "os_family", "value": "solaris", "display": "Solaris"}),
            "is not an OS family",
        ),
        (
            json!({"kind": "product", "value": "openssh"}),
            "vendor:product",
        ),
        (
            json!({"kind": "product", "value": "a:b:c"}),
            "vendor:product",
        ),
        (
            json!({"kind": "model", "value": "x"}),
            "unknown variant `model`",
        ),
        (
            json!({"kind": "vendor", "value": " HP"}),
            "spaces around it",
        ),
    ] {
        let repo = Repo::new();
        let mut rows = families.clone();
        rows.push(row);
        repo.table("normalize", &rows);
        let problems = repo.problems();
        let place = format!("tables/normalize.jsonl:{line}: ");
        assert!(
            problems
                .iter()
                .any(|problem| problem.starts_with(&place) && problem.contains(reason)),
            "expected {reason:?}, got {problems:#?}"
        );
    }

    let repo = Repo::new();
    let mut rows = families.clone();
    rows[0] = with(&rows[0], "display", None);
    repo.table("normalize", &rows);
    assert!(repo.problems()[0].contains("normalize.jsonl:1: `display` is required"));
    repo.table("normalize", &families[1..]);
    assert_eq!(
        repo.problems(),
        [r#"tables/normalize.jsonl: no `os_family` row for "windows""#]
    );
}

#[test]
fn product_rows_are_checked() {
    let row = &valid_rows("products")[0];
    assert_refused(
        "products",
        &with(row, "source", Some(json!("nmap"))),
        "is not in sources/",
    );
    assert_refused(
        "products",
        &with(row, "name", Some(json!("first"))),
        "is already mapped at",
    );
    assert_refused(
        "products",
        &with(row, "id", Some(json!("x"))),
        "unknown field `id`",
    );
}

#[test]
fn files_of_another_form_are_refused() {
    let repo = Repo::new();
    repo.table("eol", &[json!({})]);
    assert!(repo.problems()[0].starts_with("tables/eol.jsonl:1: missing field `id`"));
    repo.write("tables/eol.jsonl", b"\n");
    assert_eq!(repo.problems(), ["tables/eol.jsonl:1: the line is blank"]);
    repo.write("tables/eol.jsonl", b"");
    repo.write("tables/dhcpp.jsonl", b"");
    assert_eq!(
        repo.problems(),
        ["tables/dhcpp.jsonl: not a table of the format"]
    );
    std::fs::remove_file(repo.path().join("tables/dhcpp.jsonl")).unwrap();
    std::fs::remove_file(repo.path().join("tables/syn.jsonl")).unwrap();
    assert!(repo.problems()[0].starts_with("tables/syn.jsonl: "));
    repo.write("tables/syn.jsonl", br#"{"id":"a","id":"b"}"#);
    assert!(repo.problems()[0].contains("duplicate field `id`"));
}

#[test]
fn sources_are_checked() {
    let bad = |cell: &str, value: Value| with(&source("other"), cell, Some(value));
    for (description, reason) in [
        (bad("name", json!("another")), "`name` must be the name"),
        (bad("version", json!("main")), "full commit hash or a date"),
        (
            bad("version", json!("2026-02-30")),
            "full commit hash or a date",
        ),
        (
            bad("url", json!("example.com")),
            "`url` must be an https address",
        ),
        (bad("license", json!("")), "`license` is empty"),
        (bad("extra", json!(1)), "unknown field `extra`"),
        (
            bad("files", json!([{"name": "a.csv", "sha256": "00"}])),
            "date they were fetched",
        ),
    ] {
        let repo = Repo::new();
        repo.source("other", &description);
        let problems = repo.problems();
        assert!(
            problems
                .iter()
                .any(|problem| problem.starts_with("sources/other/source.json: ")
                    && problem.contains(reason)),
            "expected {reason:?}, got {problems:#?}"
        );
    }
    for file in ["NOTICE", "LICENSE"] {
        let repo = Repo::new();
        repo.write(&format!("sources/sample/{file}"), b"\n");
        assert_eq!(
            repo.problems(),
            [format!("sources/sample/{file}: the file is empty")]
        );
    }
}

#[test]
fn committed_copies_must_match_their_digest() {
    let repo = Repo::new();
    let mut description = source("copied");
    description["version"] = json!("2026-12-18");
    // The digest of "abc", from FIPS 180-4.
    description["files"] = json!([{"name": "a.csv",
        "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}]);
    repo.source("copied", &description);
    repo.write("sources/copied/files/a.csv", b"abc");
    assert_eq!(repo.problems(), [""; 0]);

    repo.write("sources/copied/files/a.csv", b"abd");
    assert!(repo.problems()[0].starts_with("sources/copied/files/a.csv: its SHA-256 is "));
    repo.write("sources/copied/files/a.csv", b"abc");
    repo.write("sources/copied/files/b.csv", b"");
    assert_eq!(
        repo.problems(),
        ["sources/copied/files/b.csv: the copy is not listed in source.json"]
    );
}
