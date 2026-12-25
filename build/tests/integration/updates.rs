//! What the weekly update takes from the latest sources, and the build of
//! sources fetched at their pinned commits.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use device_catalog_build::{
    pack::Pack,
    update::{Latest, REOPEN_NOTICE, Updated, update},
};
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::{
    converts::{
        DHCP, DHCP_XML, HTTP, HTTP_XML, MDNS, MDNS_XML, REGEXES_YAML, SSH, SSH_XML, repo, rows,
    },
    ieee::{MAL, ieee_source},
    repo::{Repo, Upstream, git},
};

/// A repository whose `recog` and `uap-core` are pinned to commits of
/// stand-in upstreams that the cache already holds, and whose `ieee-ra`
/// has committed copies.
struct Setup {
    repo: Repo,
    cache: TempDir,
    recog: Upstream,
    uap: Upstream,
    recog_commit: String,
    uap_commit: String,
}

const MAM: [(&str, &str); 1] = [("70B3D51", "Apple, Inc.")];
const MAS: [(&str, &str); 1] = [("8C1F64AFA", "HP Inc.")];

fn setup() -> Setup {
    let repo = repo();
    let copy = |rows: &[(&str, &str)]| {
        let mut rows = rows.to_vec();
        rows.sort_unstable();
        let mut text = String::from("Assignment,Organization Name\n");
        for (prefix, name) in rows {
            let name = if name.contains(',') {
                format!("\"{name}\"")
            } else {
                name.to_owned()
            };
            text.push_str(&format!("{prefix},{name}\n"));
        }
        text
    };
    ieee_source(&repo, &copy(&MAL), &copy(&MAM), &copy(&MAS));
    let mut maps = vec![
        json!({"source": "recog", "name": "Apple", "vendor": "Apple"}),
        json!({"source": "recog", "name": "HP", "vendor": "HP"}),
    ];
    for (name, vendor) in [
        ("Apple, Inc.", "Apple"),
        ("Apple Computer", "Apple"),
        ("HP Inc.", "HP"),
    ] {
        maps.push(json!({"source": "ieee-ra", "name": name, "vendor": vendor}));
    }
    repo.table("vendor_map", &maps);

    let recog = Upstream::new();
    let recog_commit = recog.commit(&[
        (SSH, SSH_XML.as_bytes()),
        (DHCP, DHCP_XML.as_bytes()),
        (MDNS, MDNS_XML.as_bytes()),
        (HTTP, HTTP_XML.as_bytes()),
        ("LICENSE", b"Copyright: 2014, Rapid7, Inc.\n"),
        ("COPYING", b"BSD-2-Clause\n"),
        ("README.md", b"Recog\n"),
    ]);
    let uap = Upstream::new();
    let uap_commit = uap.commit(&[
        ("regexes.yaml", REGEXES_YAML.as_bytes()),
        ("LICENSE", b"Copyright 2009 Google Inc.\n"),
    ]);
    repo.fetched_source("recog", &recog_commit);
    repo.fetched_source("uap-core", &uap_commit);
    let cache = tempfile::tempdir().unwrap();
    recog.seed(cache.path(), "recog");
    uap.seed(cache.path(), "uap-core");
    Setup {
        repo,
        cache,
        recog,
        uap,
        recog_commit,
        uap_commit,
    }
}

/// Writes a list as IEEE publishes it: with addresses, CRLF line ends and
/// rows in reverse order.
fn download(dir: &Path, file: &str, registry: &str, rows: &[(&str, &str)]) {
    let mut text = String::from("Registry,Assignment,Organization Name,Organization Address\r\n");
    for (index, (prefix, name)) in rows.iter().rev().enumerate() {
        text.push_str(&format!(
            "{registry},{prefix},\"{name}\",\"{index} Somewhere Road, Town   US 0000{index} \"\r\n"
        ));
    }
    fs::write(dir.join(file), text).unwrap();
}

/// The latest versions: the lists given, and the commits pinned now unless
/// moved.
fn latest(setup: &Setup, mal: &[(&str, &str)], commits: &[(&str, &str)]) -> (TempDir, Latest) {
    let dir = tempfile::tempdir().unwrap();
    download(dir.path(), "oui.csv", "MA-L", mal);
    download(dir.path(), "mam.csv", "MA-M", &MAM);
    download(dir.path(), "oui36.csv", "MA-S", &MAS);
    let mut pinned = BTreeMap::from([
        ("recog".to_owned(), setup.recog_commit.clone()),
        ("uap-core".to_owned(), setup.uap_commit.clone()),
    ]);
    for (name, commit) in commits {
        pinned.insert((*name).to_owned(), (*commit).to_owned());
    }
    let latest = Latest {
        ieee: Some(dir.path().to_owned()),
        endoflife: None,
        date: "2026-12-25".to_owned(),
        commits: pinned,
    };
    (dir, latest)
}

/// Every file under `sources/`, by path.
fn sources(repo: &Repo) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(dir: &Path, files: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, files);
            } else {
                files.insert(path.clone(), fs::read(&path).unwrap());
            }
        }
    }
    let mut files = BTreeMap::new();
    walk(&repo.path().join("sources"), &mut files);
    files
}

fn run(setup: &Setup, latest: &Latest) -> anyhow::Result<Option<Updated>> {
    update(
        setup.repo.path(),
        setup.repo.path(),
        setup.cache.path(),
        latest,
    )
}

fn description(repo: &Repo, name: &str) -> Value {
    let path = repo.path().join(format!("sources/{name}/source.json"));
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn order_addresses_and_date_alone_change_nothing() {
    let setup = setup();
    let before = sources(&setup.repo);
    let (_dir, latest) = latest(&setup, &MAL, &[]);
    assert!(run(&setup, &latest).unwrap().is_none());
    assert_eq!(sources(&setup.repo), before);
}

#[test]
fn a_new_commit_that_changes_no_file_read_changes_nothing() {
    let setup = setup();
    let before = sources(&setup.repo);
    let readme = setup.recog.commit(&[("README.md", b"Recog, again\n")]);
    let (_dir, latest) = latest(&setup, &MAL, &[("recog", &readme)]);
    setup.recog.seed(setup.cache.path(), "recog");
    assert!(run(&setup, &latest).unwrap().is_none());
    assert_eq!(sources(&setup.repo), before);
}

#[test]
fn a_changed_file_moves_the_pin_and_is_summarized() {
    let setup = setup();
    let ssh = SSH_XML.replace(
        "</fingerprints>",
        r#"  <fingerprint pattern="^Added$">
    <param pos="0" name="hw.vendor" value="Apple"/>
  </fingerprint>
</fingerprints>"#,
    );
    let moved = setup.recog.commit(&[(SSH, ssh.as_bytes())]);
    let license = setup
        .uap
        .commit(&[("LICENSE", b"Copyright 2026 Google Inc.\n")]);
    setup.recog.seed(setup.cache.path(), "recog");
    setup.uap.seed(setup.cache.path(), "uap-core");
    let (_dir, latest) = latest(&setup, &MAL, &[("recog", &moved), ("uap-core", &license)]);
    let updated = run(&setup, &latest).unwrap().unwrap();
    assert_eq!(
        updated.paths,
        ["sources/recog/source.json", "sources/uap-core/source.json"]
    );
    assert_eq!(description(&setup.repo, "recog")["version"], moved.as_str());
    assert_eq!(
        description(&setup.repo, "uap-core")["version"],
        license.as_str()
    );
    // The rest of the description stays as it was.
    assert_eq!(description(&setup.repo, "recog")["license"], "MIT");
    assert_eq!(
        description(&setup.repo, "recog")["url"],
        "https://127.0.0.1:0/recog"
    );

    let summary = &updated.summary;
    assert!(summary.starts_with(REOPEN_NOTICE), "{summary}");
    assert!(
        summary.contains(&format!(
            "| `recog` | `{}` | `{moved}` |",
            setup.recog_commit
        )),
        "{summary}"
    );
    assert!(
        summary.contains("`recog`: 바뀐 파일 `xml/ssh_banners.xml`"),
        "{summary}"
    );
    assert!(
        summary.contains("`uap-core`: 라이선스 파일 `LICENSE`이 바뀌었습니다."),
        "{summary}"
    );
    assert!(summary.contains("| `ssh.jsonl` | 1 | 0 | 0 |"), "{summary}");
}

#[test]
fn a_change_of_uap_core_alone_is_counted_by_parser() {
    let setup = setup();
    let regexes = REGEXES_YAML
        .replace(
            "device_parsers:\n",
            "  - regex: '(FreeBSD)'\ndevice_parsers:\n",
        )
        .replace(
            "    device_replacement: 'Generic Smartphone'\n",
            "    device_replacement: 'Generic Smartphone'\n    brand_replacement: 'Generic'\n",
        );
    let moved = setup.uap.commit(&[("regexes.yaml", regexes.as_bytes())]);
    setup.uap.seed(setup.cache.path(), "uap-core");
    let (_dir, latest) = latest(&setup, &MAL, &[("uap-core", &moved)]);
    let updated = run(&setup, &latest).unwrap().unwrap();
    assert_eq!(updated.paths, ["sources/uap-core/source.json"]);
    let summary = &updated.summary;
    assert!(
        summary.contains(&format!(
            "| `uap-core` | `{}` | `{moved}` |",
            setup.uap_commit
        )),
        "{summary}"
    );
    assert!(
        summary.contains("| `ua/regexes.json` `os_parsers` | 1 | 0 | 0 |"),
        "{summary}"
    );
    assert!(
        summary.contains("| `ua/regexes.json` `device_parsers` | 0 | 1 | 0 |"),
        "{summary}"
    );
    assert!(!summary.contains("`user_agent_parsers` |"), "{summary}");
    assert!(!summary.contains(".jsonl` |"), "{summary}");
}

/// Commits `http` as Recog's `xml/http_servers.xml`, and runs the update
/// with that commit as the latest.
fn update_http(setup: &Setup, http: &str) -> Option<Updated> {
    let moved = setup.recog.commit(&[(HTTP, http.as_bytes())]);
    setup.recog.seed(setup.cache.path(), "recog");
    let (_dir, latest) = latest(setup, &MAL, &[("recog", &moved)]);
    run(setup, &latest).unwrap()
}

/// The fingerprints of `HTTP_XML` in reverse order.
fn reversed_http() -> String {
    let start = HTTP_XML.find("  <fingerprint").unwrap();
    let end = HTTP_XML.rfind("</fingerprints>").unwrap();
    let mut fingerprints: Vec<_> = HTTP_XML[start..end]
        .split_inclusive("</fingerprint>\n")
        .collect();
    fingerprints.reverse();
    format!(
        "{}{}{}",
        &HTTP_XML[..start],
        fingerprints.concat(),
        &HTTP_XML[end..]
    )
}

#[test]
fn http_servers_changes_only_with_its_upnp_fingerprints() {
    let setup = setup();
    let before = sources(&setup.repo);
    // Other HTTP servers added and changed, the UPnP fingerprints in
    // another order, and a description the build does not read.
    let other = reversed_http()
        .replace(r"^HP-ChaiSOE/1\.0$", r"^HP-ChaiSOE/2\.0$")
        .replace("Sonos PLAY</description>", "Sonos PLAY:1</description>")
        .replace(
            "</fingerprints>",
            r#"  <fingerprint pattern="^Apache$">
    <example>Apache</example>
    <param pos="0" name="service.product" value="HTTPD"/>
  </fingerprint>
</fingerprints>"#,
        );
    assert!(update_http(&setup, &other).is_none());
    assert_eq!(sources(&setup.repo), before);
}

#[test]
fn an_added_changed_or_removed_upnp_fingerprint_is_proposed() {
    let roku = r#"  <fingerprint pattern="^Roku UPnP/\S+ MiniUPnPd/([\d\.]+)$">"#;
    let start = HTTP_XML.find(roku).unwrap();
    let end =
        start + HTTP_XML[start..].find("</fingerprint>\n").unwrap() + "</fingerprint>\n".len();
    let added = HTTP_XML.replace(
        "</fingerprints>",
        r#"  <fingerprint pattern="^Loxone Miniserver (.*) UPnP/1.0$">
    <example>Loxone Miniserver 12.0 UPnP/1.0</example>
    <param pos="0" name="hw.vendor" value="HP"/>
  </fingerprint>
</fingerprints>"#,
    );
    let changed = HTTP_XML.replace(
        r#"<param pos="0" name="hw.device" value="Media Server"/>"#,
        r#"<param pos="0" name="hw.device" value="WAP"/>"#,
    );
    let removed = format!("{}{}", &HTTP_XML[..start], &HTTP_XML[end..]);
    for (http, counts) in [
        (added, "| `ssdp.jsonl` | 1 | 0 | 0 |"),
        (changed, "| `ssdp.jsonl` | 0 | 1 | 0 |"),
        (removed, "| `ssdp.jsonl` | 0 | 0 | 1 |"),
    ] {
        let setup = setup();
        let updated = update_http(&setup, &http).unwrap();
        assert_eq!(updated.paths, ["sources/recog/source.json"]);
        let summary = &updated.summary;
        assert!(
            summary.contains(&format!("`recog`: 바뀐 파일 `{HTTP}`")),
            "{summary}"
        );
        assert!(summary.contains(counts), "{counts}\n{summary}");
    }
}

/// Copies a directory and everything in it.
fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let target = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_dir(&path, &target);
        } else {
            fs::copy(&path, &target).unwrap();
        }
    }
}

#[test]
fn the_candidate_is_built_with_what_people_added_to_it() {
    let setup = setup();
    let before = sources(&setup.repo);
    let vendor = |id: &str, text: &str| {
        json!({"id": id, "match": text, "vendor": "Apple",
            "evidence": [{"kind": "document", "url": "https://example.com/smbios"}]})
    };
    setup.repo.table(
        "host_vendor",
        &[vendor("changed", "Apple"), vendor("removed", "Apple Inc.")],
    );
    // The branch of the open update pull request: an earlier run moved
    // uap-core on it, and people mapped a company's new name and fixed the
    // license of recog.
    let branch = tempfile::tempdir().unwrap();
    copy_dir(setup.repo.path(), branch.path());
    let license = setup
        .uap
        .commit(&[("LICENSE", b"Copyright 2026 Google Inc.\n")]);
    setup.uap.seed(setup.cache.path(), "uap-core");
    let path = branch.path().join("sources/uap-core/source.json");
    let mut uap: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    uap["version"] = json!(license);
    fs::write(&path, uap.to_string()).unwrap();
    let path = branch.path().join("sources/recog/source.json");
    let mut recog: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    recog["license"] = json!("BSD-2-Clause");
    fs::write(&path, recog.to_string()).unwrap();
    let path = branch.path().join("tables/vendor_map.jsonl");
    let mut map = fs::read_to_string(&path).unwrap();
    map.push_str(&json!({"source": "ieee-ra", "name": "New Name", "vendor": "Apple"}).to_string());
    map.push('\n');
    fs::write(&path, map).unwrap();
    let eol = json!({"id": "eol-1", "os_name": "Ubuntu", "eol": "2036-04-30",
        "evidence": [{"kind": "document", "url": "https://example.com/ubuntu"}]});
    fs::write(branch.path().join("tables/eol.jsonl"), format!("{eol}\n")).unwrap();
    let vendors = [
        vendor("changed", "Apple Computer"),
        vendor("added", "Apple"),
    ];
    let vendors: String = vendors.iter().map(|row| format!("{row}\n")).collect();
    fs::write(branch.path().join("tables/host_vendor.jsonl"), vendors).unwrap();
    let os = json!({"id": "os", "os_family": "linux", "name": "Ubuntu", "os_name": "Ubuntu",
        "evidence": [{"kind": "document", "url": "https://example.com/ubuntu"}]});
    fs::write(
        branch.path().join("tables/host_os.jsonl"),
        format!("{os}\n"),
    )
    .unwrap();

    let ssh = SSH_XML.replace(
        "</fingerprints>",
        r#"  <fingerprint pattern="^Added$">
    <param pos="0" name="hw.vendor" value="Apple"/>
  </fingerprint>
</fingerprints>"#,
    );
    let moved = setup.recog.commit(&[(SSH, ssh.as_bytes())]);
    setup.recog.seed(setup.cache.path(), "recog");
    let mut mal = MAL.to_vec();
    mal[0] = ("001122", "New Name");
    let (_dir, latest) = latest(&setup, &mal, &[("recog", &moved), ("uap-core", &license)]);
    let updated = update(
        setup.repo.path(),
        branch.path(),
        setup.cache.path(),
        &latest,
    )
    .unwrap()
    .unwrap();

    // `main` is left as it is; the branch gets the new sources and keeps
    // what people changed.
    assert_eq!(sources(&setup.repo), before);
    let read = |name: &str| -> Value {
        let path = branch.path().join(format!("sources/{name}/source.json"));
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    };
    assert_eq!(read("recog")["version"], moved.as_str());
    assert_eq!(read("recog")["license"], "BSD-2-Clause");
    assert_eq!(read("ieee-ra")["version"], "2026-12-25");
    assert_eq!(read("uap-core")["version"], license.as_str());

    // The summary is of the branch as it now is: the new name is mapped, so
    // no prefix lost its vendor and no name is newly unmapped, and it
    // compares with `main`, so the earlier move of uap-core is there too.
    let summary = &updated.summary;
    assert!(!summary.contains("001122"), "{summary}");
    assert!(!summary.contains("New Name"), "{summary}");
    assert!(summary.contains("| `ssh.jsonl` | 1 | 0 | 0 |"), "{summary}");
    assert!(summary.contains("| `eol.jsonl` | 1 | 0 | 0 |"), "{summary}");
    assert!(
        summary.contains("| `host_os.jsonl` | 1 | 0 | 0 |\n| `host_vendor.jsonl` | 1 | 1 | 1 |"),
        "{summary}"
    );
    assert!(!summary.contains("| `oui.jsonl`"), "{summary}");
    assert!(
        summary.contains(&format!(
            "| `uap-core` | `{}` | `{license}` |",
            setup.uap_commit
        )),
        "{summary}"
    );

    // Built from `main` alone, the same update loses the prefix's vendor.
    let updated = run(&setup, &latest).unwrap().unwrap();
    assert!(
        updated.summary.contains("MA-L 001122\tApple\tNew Name"),
        "{}",
        updated.summary
    );
}

/// Every file under `sources/` of a checkout, by path within it.
fn sources_of(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut dirs = vec![root.join("sources")];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                let bytes = fs::read(&path).unwrap();
                files.insert(path.strip_prefix(root).unwrap().to_owned(), bytes);
            }
        }
    }
    files
}

#[test]
fn a_candidate_that_already_reads_the_latest_is_left_as_it_is() {
    let setup = setup();
    let branch = tempfile::tempdir().unwrap();
    copy_dir(setup.repo.path(), branch.path());
    let ssh = SSH_XML.replace(
        "</fingerprints>",
        r#"  <fingerprint pattern="^Added$">
    <param pos="0" name="hw.vendor" value="Apple"/>
  </fingerprint>
</fingerprints>"#,
    );
    let moved = setup.recog.commit(&[(SSH, ssh.as_bytes())]);
    setup.recog.seed(setup.cache.path(), "recog");
    let mut mal = MAL.to_vec();
    mal.push(("ABCDEF", "Apple, Inc."));
    let (_dir, first) = latest(&setup, &mal, &[("recog", &moved)]);
    let updated = update(setup.repo.path(), branch.path(), setup.cache.path(), &first)
        .unwrap()
        .unwrap();
    assert_eq!(
        updated.paths,
        [
            "sources/ieee-ra/files/oui.csv",
            "sources/ieee-ra/source.json",
            "sources/recog/source.json"
        ]
    );
    let moved_on = sources_of(branch.path());

    // A week later the lists are the same but downloaded on another day,
    // and recog has a commit past the candidate's pin that changes only a
    // file the build does not read. The candidate keeps its date and pin,
    // though both still differ from `main`.
    let readme = setup.recog.commit(&[("README.md", b"Recog, again\n")]);
    setup.recog.seed(setup.cache.path(), "recog");
    let (_dir, mut again) = latest(&setup, &mal, &[("recog", &readme)]);
    again.date = "2027-01-01".to_owned();
    assert!(
        update(setup.repo.path(), branch.path(), setup.cache.path(), &again)
            .unwrap()
            .is_none()
    );
    assert_eq!(sources_of(branch.path()), moved_on);

    // When something else moves, what the candidate already has stays, and
    // the summary still compares with `main`.
    let license = setup
        .uap
        .commit(&[("LICENSE", b"Copyright 2026 Google Inc.\n")]);
    setup.uap.seed(setup.cache.path(), "uap-core");
    let (_dir, mut third) = latest(&setup, &mal, &[("recog", &readme), ("uap-core", &license)]);
    third.date = "2027-01-01".to_owned();
    let updated = update(setup.repo.path(), branch.path(), setup.cache.path(), &third)
        .unwrap()
        .unwrap();
    assert_eq!(updated.paths, ["sources/uap-core/source.json"]);
    let read = |name: &str| -> Value {
        let path = branch.path().join(format!("sources/{name}/source.json"));
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    };
    assert_eq!(read("ieee-ra")["version"], "2026-12-25");
    assert_eq!(read("recog")["version"], moved.as_str());
    let summary = &updated.summary;
    assert!(
        summary.contains("| `ieee-ra` | `2026-12-18` | `2026-12-25` |"),
        "{summary}"
    );
    assert!(
        summary.contains("`recog`: 바뀐 파일 `xml/ssh_banners.xml`"),
        "{summary}"
    );
    assert!(summary.contains("| `oui.jsonl` | 1 | 0 | 0 |"), "{summary}");
}

#[test]
fn a_candidate_goes_back_to_main_when_the_latest_reads_as_main_does() {
    let setup = setup();
    let branch = tempfile::tempdir().unwrap();
    copy_dir(setup.repo.path(), branch.path());
    let ssh = SSH_XML.replace(
        "</fingerprints>",
        r#"  <fingerprint pattern="^Added$">
    <param pos="0" name="hw.vendor" value="Apple"/>
  </fingerprint>
</fingerprints>"#,
    );
    let moved = setup.recog.commit(&[(SSH, ssh.as_bytes())]);
    setup.recog.seed(setup.cache.path(), "recog");
    let mut mal = MAL.to_vec();
    mal.push(("ABCDEF", "Apple, Inc."));
    let (_dir, first) = latest(&setup, &mal, &[("recog", &moved)]);
    update(setup.repo.path(), branch.path(), setup.cache.path(), &first)
        .unwrap()
        .unwrap();

    // Upstream takes both changes back, and uap-core changes its license.
    let reverted = setup.recog.commit(&[(SSH, SSH_XML.as_bytes())]);
    setup.recog.seed(setup.cache.path(), "recog");
    let license = setup
        .uap
        .commit(&[("LICENSE", b"Copyright 2026 Google Inc.\n")]);
    setup.uap.seed(setup.cache.path(), "uap-core");
    let (_dir, mut back) = latest(
        &setup,
        &MAL,
        &[("recog", &reverted), ("uap-core", &license)],
    );
    back.date = "2027-01-01".to_owned();
    let updated = update(setup.repo.path(), branch.path(), setup.cache.path(), &back)
        .unwrap()
        .unwrap();
    assert_eq!(
        updated.paths,
        [
            "sources/ieee-ra/files/oui.csv",
            "sources/ieee-ra/source.json",
            "sources/recog/source.json",
            "sources/uap-core/source.json"
        ]
    );
    // The copy is `main`'s again, and so are the date, digests and pin.
    let oui = Path::new("sources/ieee-ra/files/oui.csv");
    assert_eq!(
        sources_of(branch.path())[oui],
        sources_of(setup.repo.path())[oui]
    );
    let read = |root: &Path, name: &str| -> Value {
        let path = root.join(format!("sources/{name}/source.json"));
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    };
    for name in ["ieee-ra", "recog"] {
        assert_eq!(
            read(branch.path(), name),
            read(setup.repo.path(), name),
            "{name}"
        );
    }
    assert_eq!(read(branch.path(), "uap-core")["version"], license.as_str());
    let summary = &updated.summary;
    assert!(!summary.contains("`ieee-ra` |"), "{summary}");
    assert!(!summary.contains("`recog` |"), "{summary}");
    assert!(!summary.contains(".jsonl` |"), "{summary}");
}

#[test]
fn a_renamed_company_is_proposed_with_the_prefix_that_lost_its_vendor() {
    let setup = setup();
    let mut mal = MAL.to_vec();
    // Names that must not turn into Markdown, a mention or a link.
    mal[0] = ("001122", "New Name ``` @someone #12");
    mal.push(("ABCDEF", "Apple, Inc."));
    let (_dir, latest) = latest(&setup, &mal, &[]);
    let updated = run(&setup, &latest).unwrap().unwrap();
    assert_eq!(
        updated.paths,
        [
            "sources/ieee-ra/files/oui.csv",
            "sources/ieee-ra/source.json"
        ]
    );
    let description = description(&setup.repo, "ieee-ra");
    assert_eq!(description["version"], "2026-12-25");
    // The copies of the lists that did not change keep their digests, and
    // the repository passes its checks with the new ones.
    setup.repo.load();
    let copy = fs::read_to_string(setup.repo.path().join("sources/ieee-ra/files/oui.csv")).unwrap();
    assert!(copy.contains("ABCDEF,\"Apple, Inc.\"\n"), "{copy}");
    assert!(!copy.contains("Road"), "{copy}");

    let summary = &updated.summary;
    assert!(
        summary.contains("| `ieee-ra` | `2026-12-18` | `2026-12-25` |"),
        "{summary}"
    );
    assert!(summary.contains("| `oui.jsonl` | 1 | 0 | 1 |"), "{summary}");
    let fenced = |line: &str| {
        let at = summary
            .find(line)
            .unwrap_or_else(|| panic!("{line:?} in {summary}"));
        let before = &summary[..at];
        // An open fence of four backticks, which the name's three cannot close.
        before
            .rfind("````text\n")
            .is_some_and(|open| !before[open + 8..].contains("\n````"))
    };
    assert!(fenced("MA-L 001122\tApple\tNew Name ``` @someone #12"));
    assert!(fenced(
        "ieee-ra\tvendor_map.jsonl\tNew Name ``` @someone #12"
    ));
    // Nothing from the sources stands outside a code block.
    for line in summary.lines().filter(|line| line.contains('@')) {
        assert!(line.contains("@someone"), "{line}");
    }
}

#[test]
fn a_list_cut_short_or_of_another_form_fails_and_writes_nothing() {
    let setup = setup();
    let before = sources(&setup.repo);
    let (_dir, short) = latest(&setup, &MAL[..1], &[]);
    let error = run(&setup, &short).unwrap_err().to_string();
    assert!(error.contains("looks cut short"), "{error}");

    let (dir, broken) = latest(&setup, &MAL, &[]);
    fs::write(
        dir.path().join("mam.csv"),
        "Registry,Assignment,Organization\r\nMA-M,70B3D51,x\r\n",
    )
    .unwrap();
    let error = format!("{:#}", run(&setup, &broken).unwrap_err());
    assert!(error.contains("the header is"), "{error}");

    let (dir, missing) = latest(&setup, &MAL, &[]);
    fs::remove_file(dir.path().join("oui36.csv")).unwrap();
    assert!(run(&setup, &missing).is_err());

    let (_dir, bad_commit) = latest(&setup, &MAL, &[("recog", "main")]);
    assert!(run(&setup, &bad_commit).is_err());
    let unknown = "0123456789abcdef0123456789abcdef01234567";
    let (_dir, unknown) = latest(&setup, &MAL, &[("recog", unknown)]);
    // The cache does not hold it, and it cannot be fetched.
    assert!(run(&setup, &unknown).is_err());
    assert_eq!(sources(&setup.repo), before);
}

#[test]
fn the_build_fetches_pinned_files_into_its_cache_and_reads_them_back() {
    let setup = setup();
    git(setup.repo.path(), &["init", "--quiet"]);
    git(setup.repo.path(), &["add", "."]);
    git(
        setup.repo.path(),
        &["commit", "--quiet", "--message", "test"],
    );
    let out = tempfile::tempdir().unwrap();
    let build = || {
        let output = Command::new(env!("CARGO_BIN_EXE_device-catalog"))
            .arg("--repo")
            .arg(setup.repo.path())
            .arg("build")
            .arg("--out")
            .arg(out.path())
            .arg("--cache")
            .arg(setup.cache.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        fs::read(out.path().join("device-catalog-00000000.0.tar.zst")).unwrap()
    };
    let first = build();
    assert_eq!(first, build());
    let pack = Pack::read(&first).unwrap();
    for file in [
        "oui.jsonl",
        "dhcp_vendor_class.jsonl",
        "mdns.jsonl",
        "ssh.jsonl",
        "ssdp.jsonl",
        "ua_map.jsonl",
        "products.jsonl",
    ] {
        assert!(!rows(&pack, file).is_empty(), "{file}");
    }
    let regexes: Value = serde_json::from_slice(&pack.files["ua/regexes.json"]).unwrap();
    assert!(!regexes["os_parsers"].as_array().unwrap().is_empty());

    // A pin the cache does not hold is fetched from its address, which
    // fails here, and so does the build.
    setup
        .repo
        .fetched_source("recog", "0123456789abcdef0123456789abcdef01234567");
    let output = Command::new(env!("CARGO_BIN_EXE_device-catalog"))
        .arg("--repo")
        .arg(setup.repo.path())
        .args(["build", "--out"])
        .arg(out.path())
        .arg("--cache")
        .arg(setup.cache.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("recog: git could not fetch"), "{stderr}");
}

#[test]
fn the_update_command_prints_what_it_wrote() {
    let setup = setup();
    let mut mal = MAL.to_vec();
    mal.push(("ABCDEF", "Apple, Inc."));
    let (dir, latest) = latest(&setup, &mal, &[]);
    let summary = dir.path().join("body.md");
    let mut command = Command::new(env!("CARGO_BIN_EXE_device-catalog"));
    command
        .arg("--repo")
        .arg(setup.repo.path())
        .arg("update")
        .arg("--ieee")
        .arg(dir.path())
        // Not read: the repository has no `endoflife-date`.
        .arg("--endoflife")
        .arg(dir.path())
        .args(["--date", &latest.date])
        .arg("--summary")
        .arg(&summary)
        .arg("--cache")
        .arg(setup.cache.path());
    for (name, commit) in &latest.commits {
        command.args(["--commit", &format!("{name}={commit}")]);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "sources/ieee-ra/files/oui.csv\nsources/ieee-ra/source.json\n"
    );
    assert!(
        fs::read_to_string(summary)
            .unwrap()
            .starts_with(REOPEN_NOTICE)
    );
}
