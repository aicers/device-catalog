//! The public sources pinned under `sources/`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{problem::Problem, rows::parse_exact, vocab::is_iso_date};

pub(crate) const SOURCES_DIR: &str = "sources";
const README: &str = "README.md";
pub(crate) const DESCRIPTION: &str = "source.json";
const NOTICE: &str = "NOTICE";
const LICENSE: &str = "LICENSE";
pub(crate) const COPIES_DIR: &str = "files";

/// A file of a source, with the digest of its content.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceFile {
    pub name: String,
    pub sha256: String,
}

/// The content of `sources/<name>/source.json`.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Description {
    name: String,
    url: String,
    version: String,
    license: String,
    license_url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    files: Vec<SourceFile>,
}

/// A public source.
#[derive(Clone, Debug)]
pub struct Source {
    pub name: String,
    pub url: String,
    /// The pinned commit, or the date the committed copies were fetched.
    pub version: String,
    pub license: String,
    pub license_url: String,
    /// The copyright notice.
    pub notice: String,
    /// The text of the license.
    pub license_text: String,
    /// The committed copies. Empty for a source fetched at build time.
    pub files: Vec<SourceFile>,
    /// The content of the committed copies, by name.
    pub copies: BTreeMap<String, Vec<u8>>,
}

impl Source {
    /// Returns the content of the source's `source.json`, with `version`
    /// and `files` as given, in the form the build writes it.
    ///
    /// # Errors
    ///
    /// Returns an error if the description cannot be written as JSON.
    pub(crate) fn description(
        &self,
        version: &str,
        files: Vec<SourceFile>,
    ) -> serde_json::Result<Vec<u8>> {
        let description = Description {
            name: self.name.clone(),
            url: self.url.clone(),
            version: version.to_owned(),
            license: self.license.clone(),
            license_url: self.license_url.clone(),
            files,
        };
        let mut bytes = serde_json::to_vec_pretty(&description)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

/// Returns the lowercase hexadecimal SHA-256 digest of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Returns the entries of a directory by name, without dotfiles.
pub(crate) fn list_dir(path: &Path) -> std::io::Result<BTreeMap<String, bool>> {
    let mut entries = BTreeMap::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with('.') {
            entries.insert(name, entry.file_type()?.is_dir());
        }
    }
    Ok(entries)
}

/// Reads every source under `root`, in name order.
pub(crate) fn load(root: &Path, problems: &mut Vec<Problem>) -> Vec<Source> {
    let entries = match list_dir(&root.join(SOURCES_DIR)) {
        Ok(entries) => entries,
        Err(error) => {
            problems.push(Problem::file(SOURCES_DIR, error.to_string()));
            return Vec::new();
        }
    };
    let mut sources = Vec::new();
    for (name, is_dir) in entries {
        if is_dir {
            sources.extend(load_one(root, &name, problems));
        } else if name != README {
            problems.push(Problem::file(
                format!("{SOURCES_DIR}/{name}"),
                "a source is a directory",
            ));
        }
    }
    sources
}

fn load_one(root: &Path, dir: &str, problems: &mut Vec<Problem>) -> Option<Source> {
    let base = format!("{SOURCES_DIR}/{dir}");
    let found_before = problems.len();

    let entries = match list_dir(&root.join(&base)) {
        Ok(entries) => entries,
        Err(error) => {
            problems.push(Problem::file(base, error.to_string()));
            return None;
        }
    };
    for name in entries.keys() {
        if ![DESCRIPTION, NOTICE, LICENSE, COPIES_DIR].contains(&name.as_str()) {
            problems.push(Problem::file(
                format!("{base}/{name}"),
                "not a file of the source format",
            ));
        }
    }

    let notice = read_text(root, &format!("{base}/{NOTICE}"), problems);
    let license_text = read_text(root, &format!("{base}/{LICENSE}"), problems);
    let path = format!("{base}/{DESCRIPTION}");
    let text = read_text(root, &path, problems)?;
    let description: Description = match parse_exact(text.as_bytes()) {
        Ok(description) => description,
        Err(error) => {
            problems.push(Problem::file(path, error.to_string()));
            return None;
        }
    };
    check_description(&description, dir, &path, problems);
    let copies = load_copies(
        root,
        &base,
        &description,
        entries.contains_key(COPIES_DIR),
        problems,
    );

    if problems.len() > found_before {
        return None;
    }
    Some(Source {
        name: description.name,
        url: description.url,
        version: description.version,
        license: description.license,
        license_url: description.license_url,
        notice: notice?,
        license_text: license_text?,
        files: description.files,
        copies,
    })
}

fn read_text(root: &Path, path: &str, problems: &mut Vec<Problem>) -> Option<String> {
    match fs::read_to_string(root.join(path)) {
        Ok(text) if text.trim().is_empty() => {
            problems.push(Problem::file(path, "the file is empty"));
            None
        }
        Ok(text) => Some(text),
        Err(error) => {
            problems.push(Problem::file(path, error.to_string()));
            None
        }
    }
}

fn check_description(
    description: &Description,
    dir: &str,
    path: &str,
    problems: &mut Vec<Problem>,
) {
    let mut require = |holds: bool, message: &str| {
        if !holds {
            problems.push(Problem::file(path, message));
        }
    };
    require(
        description.name == dir,
        "`name` must be the name of the source's directory",
    );
    for (cell, url) in [
        ("url", &description.url),
        ("license_url", &description.license_url),
    ] {
        require(
            url.starts_with("https://") && !url.contains(char::is_whitespace),
            &format!("`{cell}` must be an https address"),
        );
    }
    require(!description.license.trim().is_empty(), "`license` is empty");

    let is_commit = description.version.len() == 40
        && description
            .version
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    let is_date = is_iso_date(&description.version);
    if description.files.is_empty() {
        require(
            is_commit || is_date,
            "`version` must be a full commit hash or a date (YYYY-MM-DD)",
        );
    } else {
        require(
            is_date,
            "`version` of a source with committed copies must be the date they were fetched (YYYY-MM-DD)",
        );
    }
}

fn load_copies(
    root: &Path,
    base: &str,
    description: &Description,
    has_copies_dir: bool,
    problems: &mut Vec<Problem>,
) -> BTreeMap<String, Vec<u8>> {
    let mut copies = BTreeMap::new();
    let mut listed = BTreeSet::new();
    for file in &description.files {
        let path = format!("{base}/{COPIES_DIR}/{}", file.name);
        if !listed.insert(file.name.as_str()) {
            problems.push(Problem::file(path, "the copy is listed twice"));
            continue;
        }
        if file.name.contains(['/', '\\']) || file.name.starts_with('.') {
            problems.push(Problem::file(path, "not a plain file name"));
            continue;
        }
        match fs::read(root.join(&path)) {
            Ok(bytes) => {
                let actual = sha256_hex(&bytes);
                if actual == file.sha256 {
                    copies.insert(file.name.clone(), bytes);
                } else {
                    problems.push(Problem::file(
                        path,
                        format!(
                            "its SHA-256 is {actual}, but {DESCRIPTION} gives {}",
                            file.sha256
                        ),
                    ));
                }
            }
            Err(error) => problems.push(Problem::file(path, error.to_string())),
        }
    }
    if has_copies_dir {
        let dir = format!("{base}/{COPIES_DIR}");
        match list_dir(&root.join(&dir)) {
            Ok(entries) => {
                for name in entries
                    .keys()
                    .filter(|name| !listed.contains(name.as_str()))
                {
                    problems.push(Problem::file(
                        format!("{dir}/{name}"),
                        format!("the copy is not listed in {DESCRIPTION}"),
                    ));
                }
            }
            Err(error) => problems.push(Problem::file(dir, error.to_string())),
        }
    }
    copies
}
