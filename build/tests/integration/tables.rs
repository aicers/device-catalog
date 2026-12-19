//! The rows of this repository's own role, SSDP and mDNS service tables,
//! and what they match.

use std::fs;

use regex::Regex;
use serde_json::{Value, json};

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
