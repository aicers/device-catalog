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

const TABLES: [&str; 16] = [
    "dhcp",
    "syn",
    "ssdp",
    "mdns",
    "roles",
    "ua_map",
    "normalize",
    "products",
    "eol",
    "host_os",
    "host_vendor",
    "vendor_map",
    "os_map",
    "device_type_map",
    "eol_map",
    "ua_samples",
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
            converted.into(),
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
        json!({"kind": "os_version", "value": "24H2", "os_name": "Windows 11"}),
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
                "evidence": [{"kind": "source_rule", "source": "sample", "rule": "linux upnp"},
                    {"kind": "document", "url": "https://example.com/upnp/device-architecture.pdf"}]}),
        ],
        "mdns" => vec![
            json!({"id": "mdns-1", "service": "_airplay._tcp", "result": {"device_type": "media"}, "grade": "low", "evidence": evidence()}),
            json!({"id": "mdns-2", "txt_key": "model", "pattern": "^Mac", "result": {"vendor": "Apple"}, "grade": "low", "evidence": evidence()}),
        ],
        "roles" => vec![
            json!({"id": "role-1", "role": "domain_controller", "all_services": [{"port": 389, "proto": "tcp"}],
                "any_service": [{"port": 88, "proto": "tcp"}, {"port": 88, "proto": "udp"}], "grade": "high",
                "evidence": [{"kind": "document", "url": "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search=kerberos"}]}),
            json!({"id": "role-2", "role": "dhcp_server", "dhcp_server": true, "grade": "high", "evidence": evidence()}),
            json!({"id": "role-3", "role": "printer", "any_mdns_service": ["_ipp._tcp", "_pdl-datastream._tcp", "_x1._udp"], "grade": "high", "evidence": evidence()}),
            json!({"id": "role-4", "role": "iot_candidate", "dhcp_vendor_class": "^udhcp", "grade": "low", "evidence": evidence()}),
        ],
        "ua_map" => vec![
            json!({"id": "ua-1", "field": "os", "family": "Ubuntu", "result": {"os_name": "Ubuntu"}, "grade": "medium", "evidence": evidence()}),
            json!({"id": "ua-2", "field": "device", "family": "iPhone", "result": {"vendor": "Apple"}, "grade": "medium", "evidence": evidence()}),
            json!({"id": "ua-3", "field": "os", "family": "Windows", "os_major": "11", "result": {"os_name": "Windows 11"}, "grade": "medium", "evidence": evidence()}),
            json!({"id": "ua-4", "field": "os", "family": "Windows", "os_major": "11", "os_minor": "", "result": {"os_name": "Windows 11"}, "grade": "medium", "evidence": evidence()}),
            json!({"id": "ua-5", "field": "os", "family": "Ubuntu", "os_major": "24", "os_minor": "04", "result": {"os_name": "Ubuntu", "os_version": "24.04"}, "grade": "medium", "evidence": evidence()}),
        ],
        "eol" => vec![
            json!({"id": "eol-1", "os_name": "Ubuntu", "os_version": "24.04", "eol": "2029-05-31",
                "evidence": [{"kind": "document", "url": "https://example.com/ubuntu/releases"}]}),
            json!({"id": "eol-2", "os_name": "Ubuntu", "eol": "2029-05-31", "evidence": evidence()}),
        ],
        "host_os" => vec![
            json!({"id": "host-os-1", "os_family": "windows", "name": "Windows 11", "build": 26100,
                "editions": ["Professional", "Core"], "os_name": "Windows 11", "os_version": "24H2",
                "evidence": [{"kind": "document", "url": "https://example.com/windows/releases"}]}),
            json!({"id": "host-os-2", "os_family": "linux", "name": "Ubuntu", "version_parts": 2,
                "os_name": "Ubuntu", "evidence": evidence()}),
        ],
        "host_vendor" => vec![
            json!({"id": "host-vendor-1", "match": "Apple Inc.", "vendor": "Apple", "evidence": evidence()}),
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
        eol: Vec::new(),
        dropped: Vec::new(),
        samples: Vec::new(),
    }]
}

/// Runs `git` in `dir` with a fixed identity, and returns its output.
pub(crate) fn git(dir: &Path, args: &[&str]) -> String {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=test", "-c", "user.email=test@example.com"])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// A Git repository standing in for a source fetched at a commit.
pub(crate) struct Upstream(TempDir);

impl Upstream {
    pub(crate) fn new() -> Self {
        let upstream = Self(tempfile::tempdir().unwrap());
        git(upstream.0.path(), &["init", "--quiet"]);
        upstream
    }

    /// Commits the files, as they are given, and returns the commit.
    pub(crate) fn commit(&self, files: &[(&str, &[u8])]) -> String {
        for (path, bytes) in files {
            let path = self.0.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        git(self.0.path(), &["add", "."]);
        git(
            self.0.path(),
            &["commit", "--quiet", "--allow-empty", "--message", "test"],
        );
        git(self.0.path(), &["rev-parse", "HEAD"])
    }

    /// Puts every commit of the repository into the build's cache for the
    /// source `name`, so that the build finds them without fetching.
    pub(crate) fn seed(&self, cache: &Path, name: &str) {
        let bare = cache.join(format!("{name}.git"));
        fs::create_dir_all(&bare).unwrap();
        git(&bare, &["init", "--quiet", "--bare"]);
        let from = self.0.path().to_str().unwrap();
        git(
            &bare,
            &["fetch", "--quiet", from, "+refs/heads/*:refs/heads/*"],
        );
    }
}

impl Repo {
    /// Adds a fetched source pinned at `commit`. Its address is one no
    /// fetch can reach without leaving this machine: a commit the cache
    /// does not hold fails at once.
    pub(crate) fn fetched_source(&self, name: &str, commit: &str) {
        let mut description = source(name);
        description["version"] = json!(commit);
        description["url"] = json!(format!("https://127.0.0.1:0/{name}"));
        self.source(name, &description);
    }
}
