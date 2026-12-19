//! A catalog repository in a temporary directory.

use std::{fs, path::Path};

use device_catalog_build::{
    catalog::{Catalog, Converted, SourceRule},
    pack::{Built, Pack, build},
    rows::{Rule, RuleFile},
    version::Version,
};
use jiff::Timestamp;
use serde_json::{Value, json};
use tempfile::TempDir;

/// 2026-12-18T12:32:19Z.
pub(crate) const BUILT_AT: i64 = 1_797_597_139;

const TABLES: [&str; 9] = [
    "dhcp",
    "syn",
    "ssdp",
    "mdns",
    "roles",
    "ua_map",
    "normalize",
    "products",
    "eol",
];
const FAMILIES: [&str; 8] = [
    "windows", "macos", "ios", "android", "linux", "bsd", "chromeos", "embedded",
];

pub(crate) struct Repo(TempDir);

impl Repo {
    /// Makes a repository with the names the test rows use, the source
    /// `sample`, and nothing else.
    pub(crate) fn new() -> Self {
        let repo = Self(tempfile::tempdir().unwrap());
        fs::create_dir(repo.path().join("tables")).unwrap();
        fs::create_dir(repo.path().join("sources")).unwrap();
        for table in TABLES {
            repo.table(table, &[]);
        }
        repo.table("normalize", &normalize_rows());
        repo.source("sample", &source("sample"));
        repo
    }

    pub(crate) fn path(&self) -> &Path {
        self.0.path()
    }

    pub(crate) fn table(&self, name: &str, rows: &[Value]) {
        let text: String = rows.iter().map(|row| format!("{row}\n")).collect();
        self.write(&format!("tables/{name}.jsonl"), text.as_bytes());
    }

    pub(crate) fn source(&self, name: &str, description: &Value) {
        let base = format!("sources/{name}");
        self.write(
            &format!("{base}/source.json"),
            description.to_string().as_bytes(),
        );
        self.write(
            &format!("{base}/NOTICE"),
            format!("Copyright {name}\n").as_bytes(),
        );
        self.write(
            &format!("{base}/LICENSE"),
            format!("Terms of {name}\n").as_bytes(),
        );
    }

    pub(crate) fn write(&self, path: &str, bytes: &[u8]) {
        let path = self.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    pub(crate) fn load(&self) -> Catalog {
        Catalog::load(self.path()).unwrap_or_else(|problems| panic!("{problems}"))
    }

    /// Returns the problems the repository is refused for.
    pub(crate) fn problems(&self) -> Vec<String> {
        match Catalog::load(self.path()) {
            Ok(_) => Vec::new(),
            Err(problems) => problems.0.iter().map(ToString::to_string).collect(),
        }
    }

    pub(crate) fn build(
        &self,
        version: &str,
        converted: Vec<Converted>,
        previous: Option<&Pack>,
    ) -> anyhow::Result<Built> {
        build(
            &self.load(),
            converted,
            version.parse::<Version>().unwrap(),
            Timestamp::from_second(BUILT_AT).unwrap(),
            previous,
        )
    }

    pub(crate) fn pack(
        &self,
        version: &str,
        converted: Vec<Converted>,
        previous: Option<&Pack>,
    ) -> Pack {
        Pack::read(&self.build(version, converted, previous).unwrap().pack).unwrap()
    }
}

pub(crate) fn normalize_rows() -> Vec<Value> {
    let mut rows: Vec<_> = FAMILIES
        .iter()
        .map(|family| json!({"kind": "os_family", "value": family, "display": family}))
        .collect();
    rows.extend([
        json!({"kind": "os_name", "value": "Ubuntu", "family": "linux"}),
        json!({"kind": "os_name", "value": "Windows 11", "family": "windows"}),
        json!({"kind": "os_version", "value": "24.04", "os_name": "Ubuntu"}),
        json!({"kind": "vendor", "value": "Apple"}),
        json!({"kind": "product", "value": "openbsd:openssh"}),
    ]);
    rows
}

pub(crate) fn source(name: &str) -> Value {
    json!({
        "name": name,
        "url": format!("https://example.com/{name}"),
        "version": "0123456789abcdef0123456789abcdef01234567",
        "license": "MIT",
        "license_url": format!("https://example.com/{name}/LICENSE"),
    })
}

pub(crate) fn evidence() -> Value {
    json!([{"kind": "capture", "date": "2026-12-18", "device": "lab VM, Ubuntu 24.04"}])
}

/// Rows the named table accepts, using every cell it has.
pub(crate) fn valid_rows(table: &str) -> Vec<Value> {
    let linux = json!({"os_family": "linux"});
    match table {
        "dhcp" => vec![
            json!({"id": "dhcp-1", "param_req_list": [1, 28, 2, 3], "class_id": "^MSFT", "client_id_type": 1,
                "client_arch": [0, 7], "ip_ttl": 64, "result": {"device_type": "server", "os_family": "linux",
                "os_name": "Ubuntu", "os_version": "24.04", "vendor": "Apple"}, "grade": "high", "evidence": evidence()}),
            json!({"id": "dhcp-2", "param_req_list": [3, 1], "result": linux, "grade": "low", "evidence": evidence()}),
        ],
        "syn" => vec![
            json!({"id": "syn-1", "ttl": 128, "df": true, "window": 65535, "window_scale": 8, "mss": 1460,
                "options": [2, 1, 3, 1, 1, 4], "result": {"os_name": "Windows 11"}, "grade": "medium", "evidence": evidence()}),
            json!({"id": "syn-2", "ttl": 255, "df": false, "window": 4128, "options": [], "result": {"device_type": "network"},
                "grade": "low", "evidence": evidence()}),
        ],
        "ssdp" => vec![
            json!({"id": "ssdp-1", "pattern": "^Linux", "result": linux, "grade": "medium",
                "evidence": [{"kind": "source_rule", "source": "sample", "rule": "linux upnp"}]}),
        ],
        "mdns" => vec![
            json!({"id": "mdns-1", "service": "_airplay._tcp", "result": {"device_type": "media"}, "grade": "low", "evidence": evidence()}),
            json!({"id": "mdns-2", "txt_key": "model", "pattern": "^Mac", "result": {"vendor": "Apple"}, "grade": "low", "evidence": evidence()}),
        ],
        "roles" => vec![
            json!({"id": "role-1", "role": "domain_controller", "all_services": [{"port": 389, "proto": "tcp"}],
                "any_service": [{"port": 88, "proto": "tcp"}, {"port": 88, "proto": "udp"}], "grade": "high", "evidence": evidence()}),
            json!({"id": "role-2", "role": "dhcp_server", "dhcp_server": true, "grade": "high", "evidence": evidence()}),
            json!({"id": "role-3", "role": "printer", "any_mdns_service": ["_ipp._tcp"], "grade": "high", "evidence": evidence()}),
            json!({"id": "role-4", "role": "iot_candidate", "dhcp_vendor_class": "^udhcp", "grade": "low", "evidence": evidence()}),
        ],
        "ua_map" => vec![
            json!({"id": "ua-1", "field": "os", "family": "Ubuntu", "result": {"os_name": "Ubuntu"}, "grade": "medium", "evidence": evidence()}),
            json!({"id": "ua-2", "field": "device", "family": "iPhone", "result": {"vendor": "Apple"}, "grade": "medium", "evidence": evidence()}),
        ],
        "products" => {
            vec![json!({"source": "sample", "name": "OpenSSH", "product": "openbsd:openssh"})]
        }
        _ => panic!("no rows for {table}"),
    }
}

/// Returns the conversion of `sample` into these rules.
pub(crate) fn converted(rules: &[(RuleFile, Value)]) -> Vec<Converted> {
    let rules = rules
        .iter()
        .map(|(file, row)| SourceRule {
            name: format!("rule of {}", row["id"].as_str().unwrap()),
            rule: Rule::parse(*file, row.to_string().as_bytes()).unwrap(),
        })
        .collect();
    vec![Converted {
        source: "sample".to_owned(),
        rules,
        dropped: Vec::new(),
    }]
}
