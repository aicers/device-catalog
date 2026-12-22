//! The rows of this repository's own role, SSDP and mDNS service tables,
//! and what they match.

use std::fs;

use regex::Regex;
use serde_json::{Value, json};
use ua_parser::{Extractor, Regexes};

use crate::repo::{Repo, source};

/// Reads a table of this repository.
fn table(name: &str) -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../tables/").to_owned() + name;
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// Returns a row without its `id` and `evidence`, the cells the issue does
/// not decide.
fn decided(row: &Value) -> Value {
    let mut row = row.clone();
    let cells = row.as_object_mut().unwrap();
    cells.remove("id");
    cells.remove("evidence");
    row
}

fn service(port: u16, proto: &str) -> Value {
    json!({"port": port, "proto": proto})
}

#[test]
fn roles_hold_every_role_with_its_conditions_and_grade() {
    let roles: Vec<_> = table("roles.jsonl").iter().map(decided).collect();
    let kerberos = json!([service(88, "tcp"), service(88, "udp")]);
    for expected in [
        json!({"role": "domain_controller", "any_service": kerberos,
            "all_services": [service(389, "tcp")], "grade": "high"}),
        json!({"role": "domain_controller", "any_service": kerberos, "grade": "medium"}),
        json!({"role": "dns_server", "any_service": [service(53, "udp")], "grade": "medium"}),
        json!({"role": "dhcp_server", "dhcp_server": true, "grade": "high"}),
        json!({"role": "printer", "any_mdns_service":
            ["_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp"], "grade": "high"}),
        json!({"role": "printer", "any_service": [service(9100, "tcp"), service(631, "tcp")],
            "grade": "medium"}),
    ] {
        assert!(roles.contains(&expected), "{expected}");
    }
    // The rest are the IoT vendor classes, all low.
    let iot: Vec<_> = roles
        .iter()
        .filter(|row| row["role"] == "iot_candidate")
        .collect();
    assert_eq!(roles.len(), 6 + iot.len());
    for row in &iot {
        let cells: Vec<_> = row.as_object().unwrap().keys().collect();
        assert_eq!(cells, ["dhcp_vendor_class", "grade", "role"], "{row}");
        assert_eq!(row["grade"], "low");
    }
}

#[test]
fn iot_vendor_classes_match_embedded_devices_alone() {
    let patterns: Vec<_> = table("roles.jsonl")
        .iter()
        .filter(|row| row["role"] == "iot_candidate")
        .map(|row| Regex::new(row["dhcp_vendor_class"].as_str().unwrap()).unwrap())
        .collect();
    let matched = |text: &str| patterns.iter().any(|pattern| pattern.is_match(text));
    // The examples of Recog's fingerprints of these devices.
    for text in [
        "AXIS,Network Camera,P3343,5.20.3",
        "AXIS,PTZ Dome Network Camera,M5014,5.50.3.7",
        "AXIS,Network Camera,P3225-LV Mk II,9.70.1.5",
        "AXIS,Network Video Encoder,M7011,5.90.1",
        "AXIS,Video Server,Q7404,5.10",
        "AXIS,Network IO Audio Module,P8221,5.10.2",
        "eWON",
        "Gallagher Group Limited",
        "vaddio",
        "udhcp 1.22.1",
        "udhcpc1.21.1",
        "udhcp 0.9.9-pre",
        "udhcp 1.36.1",
    ] {
        assert!(matched(text), "{text}");
    }
    // Windows, Android, printers, IP phones, wireless access points and
    // other network devices, PCs and TVs.
    for text in [
        "MSFT 5.0",
        "android-dhcp-14",
        "android-dhcp-7.1.1",
        "chromeos",
        "Hewlett-Packard LaserJet",
        "Mfg=Xerox;Typ=MFP;Mod=VersaLink C405;Ser=ABC123456;Loc=Print Room",
        "Canon iR-ADV C5535 III",
        "SAMSUNG Network Printer",
        "ZEBRA",
        "Polycom-VVX410",
        "ipphone.mitel.com",
        "yealink",
        "Cisco Systems, Inc. IP Phone CP-7911G",
        "Cisco AP c1830",
        "Cambium-WiFi-AP",
        "AEROHIVE",
        "MERAKI",
        "Aruba JL075A 3810M-16SFP+-2-slot Switch",
        "AAPLBSDPC/arm/Mac14,2",
        "dhcpcd-6.11.5:Linux-4.14.78:armv7l:Freescale",
        "LG_65UH5F-HJ",
    ] {
        assert!(!matched(text), "{text}");
    }
}

#[test]
fn mdns_services_give_their_kinds_of_device() {
    let services: Vec<_> = table("mdns.jsonl")
        .iter()
        .filter(|row| row.get("service").is_some())
        .map(decided)
        .collect();
    for expected in [
        json!({"service": "_airplay._tcp", "result": {"device_type": "media"}, "grade": "low"}),
        json!({"service": "_raop._tcp", "result": {"device_type": "media"}, "grade": "low"}),
        json!({"service": "_googlecast._tcp", "result": {"device_type": "media"}, "grade": "medium"}),
        json!({"service": "_axis-video._tcp",
            "result": {"device_type": "iot", "vendor": "Axis Communications"}, "grade": "medium"}),
    ] {
        assert!(services.contains(&expected), "{expected}");
    }
    // Computers sharing a printer announce these too; the reader fills the
    // kind of device from the `printer` role instead.
    for row in &services {
        assert!(
            ![
                "_ipp._tcp",
                "_ipps._tcp",
                "_printer._tcp",
                "_pdl-datastream._tcp"
            ]
            .contains(&row["service"].as_str().unwrap()),
            "{row}"
        );
    }
}

#[test]
fn the_windows_upnp_device_host_gives_the_family_alone() {
    let rules = table("ssdp.jsonl");
    let matching = |text: &str| -> Vec<Value> {
        rules
            .iter()
            .filter(|row| {
                Regex::new(row["pattern"].as_str().unwrap())
                    .unwrap()
                    .is_match(text)
            })
            .map(decided)
            .collect()
    };
    for version in ["10.0", "6.1", "6.2", "6.3"] {
        let text = format!("Microsoft-Windows/{version} UPnP/1.0 UPnP-Device-Host/1.0");
        let [rule] = &matching(&text)[..] else {
            panic!("{text}: {:?}", matching(&text))
        };
        assert_eq!(rule["result"], json!({"os_family": "windows"}), "{text}");
        assert_eq!(rule["grade"], "medium");
    }
    assert!(matching("Linux/4.9 UPnP/1.0 MiniUPnPd/1.4").is_empty());
}

/// The parsers of uap-core (Apache-2.0, Google Inc.) that read the Windows
/// NT versions, in its order.
fn windows_parsers() -> Value {
    let parser = |regex: &str, major: &str| json!({"regex": regex, "os_replacement": "Windows", "os_v1_replacement": major});
    let mut windows_8_1 = parser(r"(Win(?:dows NT |32NT\/)6\.3)", "8");
    windows_8_1["os_v2_replacement"] = json!("1");
    let mut windows_rt_8_1 = parser(r"(Windows NT 6\.3; ARM;)", "RT 8");
    windows_rt_8_1["os_v2_replacement"] = json!("1");
    json!({"user_agent_parsers": [], "device_parsers": [], "os_parsers": [
        parser(r"(Windows (?:NT 5\.2|NT 5\.1))", "XP"),
        parser(r"(Win(?:dows NT |32NT\/)6\.1)", "7"),
        parser(r"(Win(?:dows NT |32NT\/)6\.0)", "Vista"),
        parser(r"(Win 9x 4\.90)", "ME"),
        parser(r"(Windows NT 6\.2; ARM;)", "RT"),
        parser(r"(Win(?:dows NT |32NT\/)6\.2)", "8"),
        windows_rt_8_1,
        windows_8_1,
        parser(r"(Windows NT 10\.0)", "10"),
    ]})
}

#[test]
fn user_agents_give_the_windows_name_of_their_nt_version() {
    let parsers = windows_parsers().to_string();
    let parsers: Regexes<'_> = serde_json::from_str(&parsers).unwrap();
    let extractor = Extractor::try_from(parsers).unwrap();
    let rules = table("ua_map.jsonl");
    // The names of the rows that match, as a reader matches them, and how
    // many give the family alone.
    let matching = |user_agent: &str| -> (Vec<String>, usize) {
        let os = extractor.extract(user_agent).1.unwrap();
        let mut names = Vec::new();
        let mut families = 0;
        for row in rules.iter().filter(|row| {
            let is = |cell: &str, value: Option<&str>| {
                row.get(cell)
                    .is_none_or(|cell| cell.as_str() == Some(value.unwrap_or("")))
            };
            row["field"] == "os"
                && row["family"] == *os.os
                && is("os_major", os.major.as_deref())
                && is("os_minor", os.minor.as_deref())
        }) {
            assert_eq!(row["result"]["os_family"], "windows", "{row}");
            assert_eq!(row["grade"], "medium", "{row}");
            assert!(row["result"].get("os_version").is_none(), "{row}");
            match row["result"].get("os_name") {
                Some(name) => names.push(name.as_str().unwrap().to_owned()),
                None => families += 1,
            }
        }
        (names, families)
    };
    let samples: Vec<_> = table("ua_samples.jsonl")
        .iter()
        .map(|row| row["user_agent"].as_str().unwrap().to_owned())
        .collect();
    for (version, name) in [
        ("5.1", Some("Windows XP")),
        ("5.2", Some("Windows XP")),
        ("6.0", Some("Windows Vista")),
        ("6.1", Some("Windows 7")),
        ("6.2", Some("Windows 8")),
        ("6.3", Some("Windows 8.1")),
        ("10.0", None),
    ] {
        let of_version: Vec<_> = samples
            .iter()
            .filter(|sample| sample.contains(&format!("Windows NT {version};")))
            .collect();
        assert!(!of_version.is_empty(), "no sample of NT {version}");
        for sample in of_version {
            let expected: Vec<_> = name.into_iter().map(str::to_owned).collect();
            assert_eq!(matching(sample), (expected, 1), "{sample}");
        }
    }
    // What is not one of those names stays with the family alone.
    for other in [
        "Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.2; ARM; Trident/6.0)",
        "Mozilla/5.0 (Windows NT 6.3; ARM; Trident/7.0; rv:11.0) like Gecko",
        "Mozilla/4.0 (compatible; MSIE 6.0; Windows 98; Win 9x 4.90)",
    ] {
        assert_eq!(matching(other), (Vec::new(), 1), "{other}");
    }
}

#[test]
fn the_tables_reach_the_pack_and_build_the_same_bytes_twice() {
    let repo = Repo::new();
    repo.source("recog", &source("recog"));
    for name in ["normalize", "roles", "ssdp", "mdns"] {
        repo.table(name, &table(&format!("{name}.jsonl")));
    }
    let build = || repo.build("20261219.1", Vec::new(), None).unwrap().pack;
    let pack = build();
    assert_eq!(pack, build());
    let pack = device_catalog_build::pack::Pack::read(&pack).unwrap();
    for name in ["roles", "ssdp", "mdns"] {
        let written: Vec<Value> = std::str::from_utf8(&pack.files[&format!("{name}.jsonl")])
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let mut expected: Vec<_> = table(&format!("{name}.jsonl"))
            .into_iter()
            .map(|mut row| {
                row.as_object_mut().unwrap().remove("evidence");
                row
            })
            .collect();
        expected.sort_unstable_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        assert_eq!(written, expected, "{name}");
    }
}
