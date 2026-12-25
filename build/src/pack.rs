//! Writing and reading pack files.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, Read},
};

use anyhow::{Context, Result, bail, ensure};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tar::{EntryType, Header};

use crate::{
    catalog::{Catalog, Dropped, EOL, lines},
    convert::Conversion,
    host::{HOST_OS, HOST_VENDOR},
    rows::RuleFile,
    sources::{Source, SourceFile, sha256_hex},
    version::Version,
};

/// The pack format this build writes.
pub(crate) const FORMAT: u32 = 3;
/// The pack formats this build reads. Format 2 is format 3 without the two
/// files on what hosts report, and format 1 is format 2 without end of
/// support rows and without the OS versions of `ua_map.jsonl`.
const READ_FORMATS: [u32; 3] = [1, 2, FORMAT];
/// The first format with `host_os.jsonl` and `host_vendor.jsonl`.
const HOST_FORMAT: u32 = 3;
/// The limit on a pack file, and on what it unpacks to.
const MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Room for the tar headers and padding around the files.
const TAR_OVERHEAD: u64 = 1024 * 1024;
const ZSTD_LEVEL: i32 = 19;

const MANIFEST: &str = "manifest.json";
const CHANGES: &str = "changes.json";
const NOTICE: &str = "NOTICE";
const UA_REGEXES: &str = "ua/regexes.json";
const NORMALIZE: &str = "normalize.jsonl";
const PRODUCTS: &str = "products.jsonl";

/// The content of `manifest.json`.
#[derive(Debug, Deserialize, Serialize)]
pub struct Manifest {
    pub format: u32,
    pub version: String,
    pub built_at: String,
    pub sources: Vec<ManifestSource>,
    /// The SHA-256 digest of every other file in the pack.
    pub files: BTreeMap<String, String>,
}

/// A source as `manifest.json` names it.
#[derive(Debug, Deserialize, Serialize)]
pub struct ManifestSource {
    pub name: String,
    pub version: String,
    pub license: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<SourceFile>,
}

impl From<&Source> for ManifestSource {
    fn from(source: &Source) -> Self {
        Self {
            name: source.name.clone(),
            version: source.version.clone(),
            license: source.license.clone(),
            url: source.url.clone(),
            files: source.files.clone(),
        }
    }
}

/// The content of `changes.json`.
#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Changes {
    pub previous_version: Option<String>,
    pub rules: RuleChanges,
    pub sources: Vec<SourceChange>,
}

/// The `id`s of the rules, end of support rows and host rows that differ from
/// the previous pack.
#[derive(Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct RuleChanges {
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
}

/// A source whose version differs from the previous pack.
#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct SourceChange {
    pub name: String,
    pub from: Option<String>,
    pub to: Option<String>,
}

/// A pack read back from its file.
#[derive(Debug)]
pub struct Pack {
    pub version: Version,
    pub manifest: Manifest,
    /// Every file but `manifest.json`, by path.
    pub files: BTreeMap<String, Vec<u8>>,
}

/// What a build produces.
#[derive(Debug)]
pub struct Built {
    pub pack: Vec<u8>,
    /// What was left out of the pack. Not part of it.
    pub dropped: Vec<Dropped>,
}

/// Builds a pack.
///
/// The same arguments always give the same bytes. `previous` is the pack
/// `changes.json` compares this one with.
///
/// # Errors
///
/// Returns an error if the rules fail a check, if `previous` is not a
/// release older than `version`, or if the pack is over the size limit.
pub fn build(
    catalog: &Catalog,
    conversion: Conversion,
    version: Version,
    built_at: Timestamp,
    previous: Option<&Pack>,
) -> Result<Built> {
    if let Some(previous) = previous {
        ensure!(
            previous.version != Version::UNTAGGED,
            "the previous pack is not a release"
        );
        ensure!(
            version == Version::UNTAGGED || previous.version < version,
            "the previous pack {} is not older than {version}",
            previous.version
        );
    }

    let Conversion {
        converted,
        ua_regexes,
    } = conversion;
    let merged = catalog.merge(converted)?;
    let mut files = BTreeMap::new();
    for file in RuleFile::ALL {
        let rows = merged.rules.iter().filter(|rule| rule.file() == file);
        files.insert(file.name().to_owned(), to_jsonl(rows)?);
    }
    files.insert(NORMALIZE.to_owned(), to_jsonl(merged.normalize.iter())?);
    let products = catalog.products.iter().map(|row| &row.value);
    files.insert(PRODUCTS.to_owned(), to_jsonl(products)?);
    files.insert(EOL.to_owned(), to_jsonl(merged.eol.iter())?);
    files.insert(HOST_OS.to_owned(), to_jsonl(merged.host_os.iter())?);
    files.insert(HOST_VENDOR.to_owned(), to_jsonl(merged.host_vendor.iter())?);
    // Without uap-core, the structure of its regexes.yaml with no
    // expressions.
    let regexes = ua_regexes.unwrap_or_else(|| {
        serde_json::json!({
            "user_agent_parsers": [],
            "os_parsers": [],
            "device_parsers": [],
        })
    });
    files.insert(UA_REGEXES.to_owned(), to_json(&regexes)?);
    files.insert(NOTICE.to_owned(), notice(&catalog.sources).into_bytes());

    let sources: Vec<_> = catalog.sources.iter().map(ManifestSource::from).collect();
    let changes = changes(&files, &sources, previous)?;
    files.insert(CHANGES.to_owned(), to_json(&changes)?);

    let manifest = Manifest {
        format: FORMAT,
        version: version.to_string(),
        built_at: built_at.to_string(),
        sources,
        files: files
            .iter()
            .map(|(name, bytes)| (name.clone(), sha256_hex(bytes)))
            .collect(),
    };
    files.insert(MANIFEST.to_owned(), to_json(&manifest)?);

    check_size("the unpacked pack", files.values().map(Vec::len).sum())?;
    let mtime = u64::try_from(built_at.as_second()).context("the build time is before 1970")?;
    let pack = zstd::bulk::compress(&to_tar(&files, mtime)?, ZSTD_LEVEL)
        .context("compressing the pack")?;
    check_size("the pack file", pack.len())?;
    Ok(Built {
        pack,
        dropped: merged.dropped,
    })
}

fn check_size(what: &str, bytes: usize) -> Result<()> {
    ensure!(
        u64::try_from(bytes).is_ok_and(|bytes| bytes <= MAX_BYTES),
        "{what} is {bytes} bytes, over the limit of {MAX_BYTES}"
    );
    Ok(())
}

/// Writes rows as JSON, one to a line.
pub(crate) fn to_jsonl<T: Serialize>(rows: impl Iterator<Item = T>) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for row in rows {
        serde_json::to_writer(&mut bytes, &row).context("writing a row")?;
        bytes.push(b'\n');
    }
    Ok(bytes)
}

fn to_json(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value).context("writing a JSON file")?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn notice(sources: &[Source]) -> String {
    let mut text = String::from("Third-party notices of the device-catalog classification pack.\n");
    if sources.is_empty() {
        text.push_str("This pack includes nothing from third parties.\n");
    }
    let rule = "=".repeat(72);
    for source in sources {
        text.push_str(&format!(
            "\n{rule}\n{}\nSource: {}\nVersion: {}\nLicense: {} ({})\n{rule}\n\n{}\n\n{}\n",
            source.name,
            source.url,
            source.version,
            source.license,
            source.license_url,
            source.notice.trim_end(),
            source.license_text.trim_end(),
        ));
    }
    text
}

/// Writes the files as a tar archive, in name order.
fn to_tar(files: &BTreeMap<String, Vec<u8>>, mtime: u64) -> Result<Vec<u8>> {
    let mut archive = tar::Builder::new(Vec::new());
    for (name, bytes) in files {
        let mut header = Header::new_ustar();
        header.set_entry_type(EntryType::Regular);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(mtime);
        header.set_size(u64::try_from(bytes.len()).context("measuring a file")?);
        archive
            .append_data(&mut header, name, bytes.as_slice())
            .with_context(|| format!("archiving {name}"))?;
    }
    archive.into_inner().context("finishing the archive")
}

/// Returns the names of the files whose rows have an `id` in a pack of
/// `format`: the rule files, `eol.jsonl` and, where the format has them, the
/// files on what hosts report.
pub(crate) fn id_files(format: u32) -> impl Iterator<Item = &'static str> {
    let host_files: &[_] = if format >= HOST_FORMAT {
        &[HOST_OS, HOST_VENDOR]
    } else {
        &[]
    };
    RuleFile::ALL
        .into_iter()
        .map(RuleFile::name)
        .chain([EOL])
        .chain(host_files.iter().copied())
}

/// The rules, end of support rows and host rows of a pack of `format` by
/// `id`, each with its file and its cells.
pub(crate) fn rules_by_id(
    files: &BTreeMap<String, Vec<u8>>,
    format: u32,
) -> Result<BTreeMap<String, PackRule>> {
    let mut rules = BTreeMap::new();
    for name in id_files(format) {
        let bytes = files
            .get(name)
            .with_context(|| format!("the pack has no {name}"))?;
        for (index, line) in lines(bytes).enumerate() {
            let row: Value = serde_json::from_slice(line)
                .with_context(|| format!("reading {name}:{}", index + 1))?;
            let id = row
                .get("id")
                .and_then(Value::as_str)
                .with_context(|| format!("{name}:{} has no `id`", index + 1))?
                .to_owned();
            rules.insert(id, (name, row));
        }
    }
    Ok(rules)
}

/// A rule, end of support row or host row of a pack: the name of its file,
/// and its cells.
pub(crate) type PackRule = (&'static str, Value);

/// Returns the `id`s of the rules added, changed and removed between two
/// packs.
pub(crate) fn rule_changes(
    old: &BTreeMap<String, PackRule>,
    new: &BTreeMap<String, PackRule>,
) -> RuleChanges {
    let mut rules = RuleChanges::default();
    for (id, rule) in new {
        match old.get(id) {
            None => rules.added.push(id.clone()),
            Some(before) if before != rule => rules.changed.push(id.clone()),
            Some(_) => {}
        }
    }
    rules.removed = old
        .keys()
        .filter(|id| !new.contains_key(*id))
        .cloned()
        .collect();
    rules
}

fn changes(
    files: &BTreeMap<String, Vec<u8>>,
    sources: &[ManifestSource],
    previous: Option<&Pack>,
) -> Result<Changes> {
    let new_rules = rules_by_id(files, FORMAT)?;
    let (old_rules, old_sources) = match previous {
        Some(pack) => (
            rules_by_id(&pack.files, pack.manifest.format).context("reading the previous pack")?,
            pack.manifest.sources.as_slice(),
        ),
        None => (BTreeMap::new(), [].as_slice()),
    };

    let rules = rule_changes(&old_rules, &new_rules);

    let versions = |sources: &[ManifestSource]| -> BTreeMap<String, String> {
        sources
            .iter()
            .map(|source| (source.name.clone(), source.version.clone()))
            .collect()
    };
    let (old, new) = (versions(old_sources), versions(sources));
    let names: BTreeSet<_> = old.keys().chain(new.keys()).collect();
    let sources = names
        .into_iter()
        .filter(|name| old.get(*name) != new.get(*name))
        .map(|name| SourceChange {
            name: name.clone(),
            from: old.get(name).cloned(),
            to: new.get(name).cloned(),
        })
        .collect();

    Ok(Changes {
        previous_version: previous.map(|pack| pack.version.to_string()),
        rules,
        sources,
    })
}

impl Pack {
    /// Reads a pack file and checks it against its manifest.
    ///
    /// The signature is not looked at.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is not a pack of a format this build
    /// reads, if a file in it does not match the manifest, or if it is over
    /// the size limit.
    pub fn read(bytes: &[u8]) -> Result<Self> {
        check_size("the pack file", bytes.len())?;
        let mut archive = Vec::new();
        zstd::Decoder::new(Cursor::new(bytes))
            .context("opening the pack")?
            .take(MAX_BYTES + TAR_OVERHEAD)
            .read_to_end(&mut archive)
            .context("decompressing the pack")?;

        let mut files = BTreeMap::new();
        for entry in tar::Archive::new(archive.as_slice())
            .entries()
            .context("reading the archive")?
        {
            let mut entry = entry.context("reading an archive entry")?;
            let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            ensure!(
                entry.header().entry_type() == EntryType::Regular,
                "{name} is not a regular file"
            );
            let mut content = Vec::new();
            entry
                .read_to_end(&mut content)
                .with_context(|| format!("unpacking {name}"))?;
            if files.insert(name.clone(), content).is_some() {
                bail!("{name} is in the pack twice");
            }
        }
        check_size("the unpacked pack", files.values().map(Vec::len).sum())?;

        let manifest = files
            .remove(MANIFEST)
            .with_context(|| format!("the pack has no {MANIFEST}"))?;
        let manifest: Manifest =
            serde_json::from_slice(&manifest).with_context(|| format!("reading {MANIFEST}"))?;
        ensure!(
            READ_FORMATS.contains(&manifest.format),
            "the pack has format {}, not one of {READ_FORMATS:?}",
            manifest.format
        );
        let digests: BTreeMap<_, _> = files
            .iter()
            .map(|(name, content)| (name.clone(), sha256_hex(content)))
            .collect();
        ensure!(
            digests == manifest.files,
            "the files of the pack do not match its manifest"
        );
        Ok(Self {
            version: manifest.version.parse()?,
            manifest,
            files,
        })
    }
}
