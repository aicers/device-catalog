//! Fetching files of a source at its pinned commit.
//!
//! The files come from the source's Git repository through `git`, which
//! checks every object it receives against its hash: a file read at a
//! commit is the file that commit holds. Each repository is kept, bare, in
//! a cache directory, and a commit already in it is not fetched again.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use anyhow::{Context, Result, ensure};

/// Returns the files at `paths` of the commit `commit` of the Git
/// repository at `url`, fetching the commit into `cache` unless it is
/// already there.
///
/// # Errors
///
/// Returns an error if `commit` is not a full commit hash, if `git` fails,
/// if the repository has no such commit, or if the commit has no such file.
pub fn files_at(
    cache: &Path,
    name: &str,
    url: &str,
    commit: &str,
    paths: &[&str],
) -> Result<BTreeMap<String, Vec<u8>>> {
    ensure!(
        is_commit(commit),
        "{name}: {commit:?} is not a full commit hash"
    );
    let repository = repository(cache, name)?;
    let object = format!("{commit}^{{commit}}");
    if !git(&repository, &["cat-file", "-e", &object])?
        .status
        .success()
    {
        ensure!(
            url.starts_with("https://"),
            "{name}: {url:?} is not an https address"
        );
        let output = git(
            &repository,
            &["fetch", "--quiet", "--depth=1", "--no-tags", url, commit],
        )?;
        ensure!(
            output.status.success(),
            "{name}: git could not fetch {commit} from {url}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let mut files = BTreeMap::new();
    for path in paths {
        let output = git(
            &repository,
            &["cat-file", "blob", &format!("{commit}:{path}")],
        )?;
        ensure!(
            output.status.success(),
            "{name}: commit {commit} has no {path}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        files.insert((*path).to_owned(), output.stdout);
    }
    Ok(files)
}

/// Returns whether `text` is a full commit hash: 40 lowercase hexadecimal
/// digits.
pub(crate) fn is_commit(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns the cache's bare repository for a source, making it if needed.
fn repository(cache: &Path, name: &str) -> Result<PathBuf> {
    let repository = cache.join(format!("{name}.git"));
    if !repository.join("HEAD").exists() {
        fs::create_dir_all(&repository)
            .with_context(|| format!("creating {}", repository.display()))?;
        let output = git(&repository, &["init", "--quiet", "--bare"])?;
        ensure!(
            output.status.success(),
            "git could not make {}: {}",
            repository.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(repository)
}

fn git(repository: &Path, args: &[&str]) -> Result<Output> {
    Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .context("running git")
}
