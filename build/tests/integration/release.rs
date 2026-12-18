//! The command line and the scripts a release runs.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use base64::{Engine, prelude::BASE64_STANDARD};
use device_catalog_build::{
    pack::Pack,
    sign::{PackKey, verify},
};
use serde_json::Value;

use crate::repo::{BUILT_AT, Repo};

const KEY_VARIABLE: &str = "DEVICE_CATALOG_SIGNING_KEY";
const SCRIPTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts");

fn tool(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_device-catalog"));
    command.args(args).env_remove(KEY_VARIABLE);
    command
}

fn stdout(output: &Output) -> &str {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    std::str::from_utf8(&output.stdout).unwrap().trim()
}

/// Makes the repository a Git repository with one commit at `BUILT_AT`.
fn commit(repo: &Repo) {
    let date = format!("{BUILT_AT} +0900");
    for args in [
        ["init", "--quiet"].as_slice(),
        &["add", "."],
        &["commit", "--quiet", "--message", "test"],
    ] {
        let status = Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args(["-c", "user.name=test", "-c", "user.email=test@example.com"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            // An author date of its own, so that the two are told apart.
            .env("GIT_AUTHOR_DATE", "2001-02-03T04:05:06Z")
            .env("GIT_COMMITTER_DATE", &date)
            .status()
            .unwrap();
        assert!(status.success());
    }
}

/// Builds an untagged pack into `out` and returns its path.
fn build(repo: &Repo, out: &Path, version: &[&str]) -> PathBuf {
    let output = tool(&["build", "--repo"])
        .arg(repo.path())
        .arg("--out")
        .arg(out)
        .args(version)
        .output()
        .unwrap();
    stdout(&output).into()
}

#[test]
fn a_build_takes_its_time_from_the_commit() {
    let repo = Repo::new();
    commit(&repo);
    let out = tempfile::tempdir().unwrap();
    let path = build(&repo, out.path(), &[]);
    assert_eq!(path, out.path().join("device-catalog-00000000.0.tar.zst"));
    assert!(out.path().join("dropped.jsonl").exists());
    let bytes = fs::read(path).unwrap();
    let pack = Pack::read(&bytes).unwrap();
    assert_eq!(pack.manifest.version, "00000000.0");
    assert_eq!(pack.manifest.built_at, "2026-12-18T12:32:19Z");
    assert_eq!(
        bytes,
        repo.build("00000000.0", Vec::new(), None).unwrap().pack
    );

    let path = build(&repo, out.path(), &["--version", "20261218.1"]);
    assert_eq!(path, out.path().join("device-catalog-20261218.1.tar.zst"));
}

#[test]
fn a_build_compares_with_the_pack_it_is_given() {
    let repo = Repo::new();
    commit(&repo);
    let out = tempfile::tempdir().unwrap();
    let first = build(&repo, out.path(), &["--version", "20261218.9"]);
    let first = first.to_str().unwrap();
    let second = build(
        &repo,
        out.path(),
        &["--version", "20261218.10", "--previous", first],
    );
    let pack = Pack::read(&fs::read(second).unwrap()).unwrap();
    let changes: Value = serde_json::from_slice(&pack.files["changes.json"]).unwrap();
    assert_eq!(changes["previous_version"], "20261218.9");
}

#[test]
fn a_refused_table_fails_the_command_and_is_named() {
    let repo = Repo::new();
    commit(&repo);
    repo.write("tables/syn.jsonl", b"{}\n");
    let out = tempfile::tempdir().unwrap();
    for args in [["check"].as_slice(), &["build", "--out"]] {
        let mut command = tool(&["--repo"]);
        command.arg(repo.path()).args(args);
        if args.len() > 1 {
            command.arg(out.path());
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("tables/syn.jsonl:1: "), "{stderr}");
    }
    assert_eq!(fs::read_dir(out.path()).unwrap().count(), 0);
}

#[test]
fn signing_needs_a_key_and_writes_a_signature_that_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let pack = dir.path().join("pack.tar.zst");
    let sig = dir.path().join("pack.tar.zst.sig");
    fs::write(&pack, b"a pack").unwrap();
    let sign = |key: Option<&str>| {
        let mut command = tool(&["sign"]);
        command.arg(&pack).envs(key.map(|key| (KEY_VARIABLE, key)));
        command.output().unwrap()
    };
    for key in [None, Some(""), Some("c2hvcnQ=")] {
        let output = sign(key);
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(KEY_VARIABLE), "{stderr}");
        assert!(key.is_none_or(|key| key.is_empty() || !stderr.contains(key)));
        assert!(!sig.exists());
    }

    let seed = BASE64_STANDARD.encode([42; 32]);
    let output = sign(Some(&seed));
    assert_eq!(stdout(&output), "");
    let public = PackKey::from_base64(&seed).unwrap().verifying_key();
    let sig = fs::read_to_string(sig).unwrap();
    verify(&public, b"a pack", &sig).unwrap();
    assert!(verify(&public, b"a pacK", &sig).is_err());
}

#[test]
fn the_tag_check_reads_the_list_of_releases() {
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("releases.txt");
    let run = |args: &[&str]| tool(args).arg("--releases").arg(&list).output().unwrap();

    fs::write(&list, "").unwrap();
    assert_eq!(stdout(&run(&["previous-release"])), "");
    assert_eq!(
        stdout(&run(&["release-version", "--tag", "v20261218.1"])),
        "20261218.1"
    );

    fs::write(&list, "v20261218.9\nv20261218.10\n").unwrap();
    assert_eq!(stdout(&run(&["previous-release"])), "20261218.10");
    let before = ["previous-release", "--before", "20261218.10"];
    assert_eq!(stdout(&run(&before)), "20261218.9");
    for tag in ["v20261218.10", "v20261218.2", "v20261332.1", "v1.0.0"] {
        assert!(
            !run(&["release-version", "--tag", tag]).status.success(),
            "{tag}"
        );
    }
}

/// Runs the publish script with a stand-in for `gh`, which logs each call
/// and fails the calls that match `fail`. Returns whether the script
/// succeeded, and the log.
fn publish(fail: &str, assets: &str) -> (bool, String) {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log");
    let gh = dir.path().join("gh");
    let script = r#"#!/usr/bin/env bash
echo "$1 $2 $3 $4" >> "${LOG}"
if [ -n "${FAIL}" ] && [[ "$1 $2" == ${FAIL} ]]; then exit 1; fi
case "$1 $2" in
  "api --paginate") echo 77 ;;
  "release view") printf '%s' "${ASSETS}" ;;
esac
"#;
    fs::write(&gh, script).unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
    let pack = dir.path().join("p.tar.zst");
    fs::write(&pack, "12345").unwrap();
    fs::write(dir.path().join("p.tar.zst.sig"), "123").unwrap();

    let mut path = dir.path().as_os_str().to_owned();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap());
    let output = Command::new(format!("{SCRIPTS}/publish-release.sh"))
        .arg("20261218.1")
        .arg(&pack)
        .env("PATH", path)
        .env("GH_REPO", "owner/repo")
        .env("LOG", &log)
        .env("FAIL", fail)
        .env("ASSETS", assets)
        .output()
        .unwrap();
    (output.status.success(), fs::read_to_string(log).unwrap())
}

#[test]
fn a_release_is_published_only_with_both_files() {
    const BOTH: &str = "p.tar.zst.sig 3 uploaded\np.tar.zst 5 uploaded\n";
    const PUBLISH: &str = "release edit v20261218.1 --draft=false";

    let (succeeded, log) = publish("", BOTH);
    assert!(succeeded, "{log}");
    let calls: Vec<_> = log.lines().collect();
    assert_eq!(
        calls,
        [
            "api --paginate repos/owner/repo/releases?per_page=100 --jq",
            "api --method DELETE repos/owner/repo/releases/77",
            "release create v20261218.1 --draft",
            "release view v20261218.1 --json",
            PUBLISH,
        ]
    );

    for (fail, assets) in [
        ("api --paginate", BOTH),
        ("api --method", BOTH),
        ("release create", BOTH),
        ("release view", BOTH),
        ("", ""),
        ("", "p.tar.zst 5 uploaded\n"),
        ("", "p.tar.zst.sig 3 uploaded\n"),
        ("", "p.tar.zst 5 uploaded\np.tar.zst.sig 3 starter\n"),
        ("", "p.tar.zst 4 uploaded\np.tar.zst.sig 3 uploaded\n"),
    ] {
        let (succeeded, log) = publish(fail, assets);
        assert!(!succeeded, "{fail:?} {assets:?}");
        assert!(!log.contains(PUBLISH), "{fail:?} {assets:?}: {log}");
    }
}
