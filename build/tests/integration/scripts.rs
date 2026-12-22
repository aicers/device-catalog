//! The scripts of the weekly update: fetching the latest sources, and
//! opening or updating its pull request.

use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

use device_catalog_build::convert::endoflife;
use serde_json::json;
use tempfile::TempDir;

use crate::repo::git;

const SCRIPTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts");
const TITLE: &str = "chore(sources): update the pinned public sources";

fn executable(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Returns PATH with `dir` in front.
fn path_with(dir: &Path) -> std::ffi::OsString {
    let mut path = dir.as_os_str().to_owned();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap());
    path
}

/// A `main` on a stand-in for GitHub, a checkout of it, and what the update
/// job left.
struct Propose {
    /// The commit of `main` the update was built on.
    base: String,
    origin: TempDir,
    work: TempDir,
    update: TempDir,
    bin: TempDir,
}

const OLD: &str = "{\"version\": \"old\"}\n";
const NEW: &str = "{\"version\": \"new\"}\n";

impl Propose {
    fn new() -> Self {
        let origin = tempfile::tempdir().unwrap();
        git(origin.path(), &["init", "--quiet", "--bare"]);
        let work = tempfile::tempdir().unwrap();
        git(work.path(), &["init", "--quiet"]);
        fs::create_dir_all(work.path().join("sources/recog")).unwrap();
        fs::write(work.path().join("sources/recog/source.json"), OLD).unwrap();
        git(work.path(), &["add", "."]);
        git(work.path(), &["commit", "--quiet", "--message", "main"]);
        git(work.path(), &["branch", "--move", "main"]);
        git(
            work.path(),
            &["remote", "add", "origin", origin.path().to_str().unwrap()],
        );
        git(work.path(), &["push", "--quiet", "origin", "main"]);
        let base = git(work.path(), &["rev-parse", "HEAD"]);

        let update = tempfile::tempdir().unwrap();
        fs::write(update.path().join("paths"), "sources/recog/source.json\n").unwrap();
        fs::create_dir_all(update.path().join("files/sources/recog")).unwrap();
        fs::write(update.path().join("files/sources/recog/source.json"), NEW).unwrap();
        fs::write(update.path().join("body.md"), "the body\n").unwrap();

        // A stand-in for `gh`: logs each call, and answers `pr list` by
        // running its `--jq` filter over PRS.
        let bin = tempfile::tempdir().unwrap();
        executable(
            &bin.path().join("gh"),
            r#"#!/usr/bin/env bash
printf '%s\n' "$*" >> "${LOG}"
if [ "$1 $2" = "pr list" ]; then
  if [ -n "${FAIL_LIST}" ]; then exit 1; fi
  while [ $# -gt 0 ]; do
    if [ "$1" = "--jq" ]; then jq --raw-output "$2" <<<"${PRS}"; exit; fi
    shift
  done
fi
"#,
        );
        Self {
            base,
            origin,
            work,
            update,
            bin,
        }
    }

    /// Pushes a branch from `main` with one commit a person made on it.
    fn branch_with_a_human_commit(&self, branch: &str) -> String {
        let dir = self.work.path();
        git(dir, &["checkout", "--quiet", "-b", branch]);
        fs::write(dir.join("sources/recog/NOTICE"), "a person's fix\n").unwrap();
        git(dir, &["add", "."]);
        git(dir, &["commit", "--quiet", "--message", "Fix the notice"]);
        git(dir, &["push", "--quiet", "origin", branch]);
        let commit = git(dir, &["rev-parse", "HEAD"]);
        git(dir, &["checkout", "--quiet", "main"]);
        commit
    }

    /// Runs the script; returns whether it succeeded and the calls to `gh`.
    /// The update was built on `built_on`, as `find-update-pr.sh` printed
    /// it then.
    fn run(&self, prs: &serde_json::Value, fail_list: bool, built_on: &str) -> (bool, String) {
        self.run_on(prs, fail_list, built_on, &self.base)
    }

    /// Runs the script as [`Propose::run`] does, with the update built on
    /// `base`, a commit of `main`.
    fn run_on(
        &self,
        prs: &serde_json::Value,
        fail_list: bool,
        built_on: &str,
        base: &str,
    ) -> (bool, String) {
        let log = self.bin.path().join("log");
        let _ = fs::remove_file(&log);
        let output = Command::new(format!("{SCRIPTS}/propose-update.sh"))
            .arg(self.update.path())
            .current_dir(self.work.path())
            .env("PATH", path_with(self.bin.path()))
            .env("LOG", &log)
            .env("PRS", prs.to_string())
            .env("FAIL_LIST", if fail_list { "1" } else { "" })
            .env("GH_REPO", "owner/repo")
            .env("NEW_BRANCH", "source-updates/42")
            .env("BUILT_ON", built_on)
            .env("BASE", base)
            .output()
            .unwrap();
        let calls = fs::read_to_string(&log).unwrap_or_default();
        if !output.status.success() {
            eprintln!("{}", String::from_utf8_lossy(&output.stderr));
        }
        (output.status.success(), calls)
    }

    fn origin_log(&self, branch: &str) -> Vec<String> {
        git(
            self.origin.path(),
            &["log", "--format=%H %s", &format!("refs/heads/{branch}")],
        )
        .lines()
        .map(str::to_owned)
        .collect()
    }

    fn origin_file(&self, branch: &str) -> String {
        git(
            self.origin.path(),
            &[
                "show",
                &format!("refs/heads/{branch}:sources/recog/source.json"),
            ],
        )
    }

    fn origin_branches(&self) -> String {
        git(
            self.origin.path(),
            &["for-each-ref", "--format=%(refname:short)", "refs/heads"],
        )
    }
}

const SOME_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fn pr(number: u32, branch: &str, commit: &str, login: &str, fork: bool) -> serde_json::Value {
    json!({"number": number, "headRefName": branch, "headRefOid": commit,
        "isCrossRepository": fork,
        "author": {"login": login, "is_bot": login.starts_with("app/")}})
}

#[test]
fn without_an_open_update_a_new_pull_request_is_opened() {
    let propose = Propose::new();
    // None of these is the update's own pull request.
    let others = json!([
        pr(
            3,
            "source-updates/9",
            SOME_COMMIT,
            "app/github-actions",
            true
        ),
        pr(4, "source-updates/8", SOME_COMMIT, "someone", false),
        pr(
            5,
            "someone/issue-4",
            SOME_COMMIT,
            "app/github-actions",
            false
        ),
    ]);
    let (succeeded, calls) = propose.run(&others, false, "");
    assert!(succeeded, "{calls}");
    let log = propose.origin_log("source-updates/42");
    assert_eq!(log.len(), 2, "{log:?}");
    assert!(log[0].ends_with(" Update the pinned public sources"));
    assert_eq!(propose.origin_file("source-updates/42"), NEW.trim());
    let calls: Vec<_> = calls.lines().collect();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(calls[0].starts_with("pr list --repo owner/repo --state open --base main"));
    let update = propose.update.path().display();
    assert_eq!(
        calls[1],
        format!(
            "pr create --repo owner/repo --base main --head source-updates/42 --title {TITLE} --body-file {update}/body.md"
        )
    );
}

#[test]
fn a_new_pull_request_is_made_from_the_commit_the_update_was_built_on() {
    let propose = Propose::new();
    // `main` moves after the update was built: a table changed.
    let dir = propose.work.path();
    fs::create_dir_all(dir.join("tables")).unwrap();
    fs::write(dir.join("tables/vendor_map.jsonl"), "{}\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "--quiet", "--message", "Map a name"]);
    git(dir, &["push", "--quiet", "origin", "main"]);
    let moved = git(dir, &["rev-parse", "HEAD"]);
    assert_ne!(moved, propose.base);

    let (succeeded, calls) = propose.run(&json!([]), false, "");
    assert!(succeeded, "{calls}");
    let log = propose.origin_log("source-updates/42");
    assert_eq!(log.len(), 2, "{log:?}");
    assert!(log[1].starts_with(&propose.base), "{log:?}");
    assert_eq!(propose.origin_file("source-updates/42"), NEW.trim());
    assert!(calls.contains("pr create"), "{calls}");
}

#[test]
fn a_base_that_is_not_a_commit_hash_changes_nothing() {
    let propose = Propose::new();
    for base in ["", "main", "0123"] {
        let (succeeded, calls) = propose.run_on(&json!([]), false, "", base);
        assert!(!succeeded, "{base}");
        assert!(calls.is_empty(), "{calls}");
        assert_eq!(propose.origin_branches(), "main");
    }
}

#[test]
fn an_open_update_is_updated_and_keeps_the_commits_people_added() {
    let propose = Propose::new();
    let human = propose.branch_with_a_human_commit("source-updates/7");
    let open = json!([pr(
        7,
        "source-updates/7",
        &human,
        "app/github-actions",
        false
    )]);
    let built_on = format!("7 source-updates/7 {human}");
    let (succeeded, calls) = propose.run(&open, false, &built_on);
    assert!(succeeded, "{calls}");
    let log = propose.origin_log("source-updates/7");
    assert_eq!(log.len(), 3, "{log:?}");
    assert!(log[0].ends_with(" Update the pinned public sources"));
    assert!(log[1].starts_with(&human), "{log:?}");
    assert_eq!(propose.origin_file("source-updates/7"), NEW.trim());
    assert!(!propose.origin_branches().contains("source-updates/42"));
    let update = propose.update.path().display();
    assert_eq!(
        calls.lines().last().unwrap(),
        format!("pr edit 7 --repo owner/repo --body-file {update}/body.md")
    );
    assert!(!calls.contains("pr create"));

    // Run again with nothing new, built on the new head: no commit, and the
    // body is replaced.
    let head = log[0].split(' ').next().unwrap();
    let open = json!([pr(7, "source-updates/7", head, "app/github-actions", false)]);
    let (succeeded, calls) = propose.run(&open, false, &format!("7 source-updates/7 {head}"));
    assert!(succeeded, "{calls}");
    assert_eq!(propose.origin_log("source-updates/7"), log);
    assert!(calls.contains("pr edit 7"));
}

#[test]
fn an_update_built_on_another_head_changes_nothing() {
    let propose = Propose::new();
    let human = propose.branch_with_a_human_commit("source-updates/7");
    let open = json!([pr(
        7,
        "source-updates/7",
        &human,
        "app/github-actions",
        false
    )]);
    let before = propose.origin_log("source-updates/7");
    // Built on `main`, before the pull request was opened; built on an
    // older head of its branch; built on a pull request since closed.
    for (prs, built_on) in [
        (&open, String::new()),
        (&open, format!("7 source-updates/7 {SOME_COMMIT}")),
        (&json!([]), format!("7 source-updates/7 {human}")),
    ] {
        let (succeeded, calls) = propose.run(prs, false, &built_on);
        assert!(!succeeded, "{built_on}");
        assert!(!calls.contains("pr edit"), "{calls}");
        assert!(!calls.contains("pr create"), "{calls}");
        assert_eq!(propose.origin_log("source-updates/7"), before);
        assert_eq!(
            propose.origin_branches(),
            "main\nsource-updates/7",
            "{built_on}"
        );
    }

    // `gh` reports a head the branch is not at.
    let stale = json!([pr(
        7,
        "source-updates/7",
        SOME_COMMIT,
        "app/github-actions",
        false
    )]);
    let built_on = format!("7 source-updates/7 {SOME_COMMIT}");
    let (succeeded, calls) = propose.run(&stale, false, &built_on);
    assert!(!succeeded);
    assert!(!calls.contains("pr edit"), "{calls}");
    assert_eq!(propose.origin_log("source-updates/7"), before);
}

#[test]
fn the_open_update_is_found_with_its_head() {
    let propose = Propose::new();
    let open = json!([
        pr(4, "source-updates/8", SOME_COMMIT, "someone", false),
        pr(
            7,
            "source-updates/7",
            SOME_COMMIT,
            "app/github-actions",
            false
        ),
    ]);
    let find = |prs: &serde_json::Value| {
        let log = propose.bin.path().join("log");
        Command::new(format!("{SCRIPTS}/find-update-pr.sh"))
            .env("PATH", path_with(propose.bin.path()))
            .env("LOG", &log)
            .env("PRS", prs.to_string())
            .env("FAIL_LIST", "")
            .env("GH_REPO", "owner/repo")
            .output()
            .unwrap()
    };
    let output = find(&open);
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("7 source-updates/7 {SOME_COMMIT}\n")
    );
    let output = find(&json!([]));
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    // A head that is not a commit hash is not taken.
    let odd = json!([pr(
        7,
        "source-updates/7",
        "main",
        "app/github-actions",
        false
    )]);
    assert!(!find(&odd).status.success());
}

#[test]
fn a_failure_opens_and_pushes_nothing() {
    let propose = Propose::new();
    let (succeeded, calls) = propose.run(&json!([]), true, "");
    assert!(!succeeded);
    assert!(!calls.contains("pr create"), "{calls}");
    assert_eq!(propose.origin_branches(), "main");

    fs::write(propose.update.path().join("paths"), "build/src/main.rs\n").unwrap();
    let (succeeded, calls) = propose.run(&json!([]), false, "");
    assert!(!succeeded);
    assert!(!calls.contains("pr create"), "{calls}");
    assert_eq!(propose.origin_branches(), "main");
}

/// Runs the fetch script in a checkout with stand-ins for `curl` and `git`;
/// `curl` fails for the address that ends with `fail`.
fn fetch_latest(fail: Option<&str>) -> (bool, TempDir) {
    let root = tempfile::tempdir().unwrap();
    for name in ["recog", "uap-core"] {
        let dir = root.path().join(format!("sources/{name}"));
        fs::create_dir_all(&dir).unwrap();
        let url = format!("https://example.com/{name}");
        fs::write(dir.join("source.json"), json!({"url": url}).to_string()).unwrap();
    }
    let bin = tempfile::tempdir().unwrap();
    executable(
        &bin.path().join("curl"),
        r#"#!/usr/bin/env bash
if [ -n "${FAIL}" ] && [[ "${@: -1}" == *"${FAIL}" ]]; then exit 22; fi
while [ $# -gt 0 ]; do
  if [ "$1" = "--output" ]; then echo "list of ${@: -1}" > "$2"; fi
  shift
done
"#,
    );
    executable(
        &bin.path().join("git"),
        r#"#!/usr/bin/env bash
[ "$1 $2" = "ls-remote --" ] && printf '0123456789abcdef0123456789abcdef01234567\tHEAD\n'
"#,
    );
    let status = Command::new(format!("{SCRIPTS}/fetch-latest.sh"))
        .arg("out")
        .current_dir(root.path())
        .env("PATH", path_with(bin.path()))
        .env("FAIL", fail.unwrap_or_default())
        .status()
        .unwrap();
    (status.success(), root)
}

#[test]
fn the_latest_sources_are_fetched_or_the_run_fails() {
    let (succeeded, root) = fetch_latest(None);
    assert!(succeeded);
    let out = root.path().join("out");
    for file in ["oui.csv", "mam.csv", "oui36.csv"] {
        let text = fs::read_to_string(out.join("ieee-ra").join(file)).unwrap();
        assert!(
            text.starts_with("list of https://standards-oui.ieee.org/"),
            "{text}"
        );
    }
    for product in endoflife::PRODUCTS {
        let file = out
            .join("endoflife-date")
            .join(endoflife::download_file(product));
        assert_eq!(
            fs::read_to_string(file).unwrap(),
            format!("list of https://endoflife.date/api/v1/products/{product}/\n")
        );
    }
    assert_eq!(
        fs::read_dir(out.join("endoflife-date")).unwrap().count(),
        endoflife::PRODUCTS.len()
    );
    let commits = fs::read_to_string(out.join("commits")).unwrap();
    let lines: Vec<_> = commits.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("recog=") && lines[0].len() == "recog=".len() + 40);
    assert!(lines[1].starts_with("uap-core="));

    // One that cannot be fetched is enough, even when the ones after it can.
    for fail in ["/oui/oui.csv", "/products/debian/", "/products/windows/"] {
        let (succeeded, root) = fetch_latest(Some(fail));
        assert!(!succeeded, "{fail}");
        assert!(!root.path().join("out/commits").exists(), "{fail}");
    }
}

#[test]
fn the_pull_request_title_passes_the_title_check() {
    // The rule of aicers/agent-instructions `conventional-title/pattern.txt`
    // at the release `.agent-instructions.toml` pins.
    let pattern = regex::Regex::new(
        r"^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([a-z0-9][a-z0-9._-]*\))?!?: [a-z](([^#]|#+[^#0-9])*(#+|[^#. \t]|#+[^#0-9. \t]))?$",
    )
    .unwrap();
    assert!(pattern.is_match(TITLE));
    let script = fs::read_to_string(format!("{SCRIPTS}/propose-update.sh")).unwrap();
    assert!(script.contains(&format!("title='{TITLE}'")));
}
