//! Moving the sources to their latest versions, and the summary of what
//! that changes for the pull request that proposes it.
//!
//! A source counts as changed only when what the build reads of it does:
//!
//! - `ieee-ra`: the sorted copy of a list, which leaves out addresses. A
//!   new order of the lines, new addresses or a new download date alone
//!   leave the copies, their digests and the date as they are.
//! - `endoflife-date`: the copy of a product, which holds the name and end
//!   of support of each release alone. Anything else endoflife.date changes
//!   leaves the source as it is.
//! - `recog` and `uap-core`: a file the converter reads, or a file with the
//!   source's license. A new commit that changes neither is not taken. Of
//!   Recog's `xml/http_servers.xml` the converter reads only the
//!   fingerprints of UPnP devices, so the file changes only when one of
//!   those is added, changed or removed.
//!
//! What is built and written is the candidate: the branch of the open
//! update pull request, with every commit people added to it, or `main`
//! when none is open. Whether a source is written is judged against the
//! candidate, so a run that finds what an earlier run already moved the
//! candidate to leaves it, its date and its pin as they are. The summary
//! judges against `main`: it compares the pack of `main` with the pack of
//! the candidate as the pull request will hold it.
//!
//! A source moves to what the build reads of its latest version, under the
//! first of these that reads the same: the candidate's version, which is
//! then left as it is; `main`'s, which the candidate goes back to; or the
//! latest, with the new date or commit.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use jiff::Timestamp;
use serde_json::Value;

use crate::{
    catalog::{Catalog, Dropped, Unmapped},
    convert::{
        self, endoflife, fetch_source, fetched_files, ieee, ieee::Registry, license_files,
        read_by_build,
    },
    fetch::is_commit,
    maps::EOL_MAP,
    pack::{self, FORMAT, Pack, PackRule, id_files, rule_changes, rules_by_id},
    rows::RuleFile,
    sources::{COPIES_DIR, DESCRIPTION, SOURCES_DIR, Source, SourceFile, sha256_hex},
    version::Version,
    vocab::is_iso_date,
};

/// A list must keep at least this share, in percent, of the rows of its
/// committed copy. A list that shrinks more is taken to be cut short.
const MIN_KEPT_PERCENT: usize = 90;
/// The most entries a list of the summary shows, and the most characters
/// of each, which keep the body under GitHub's limit of 65536 characters.
const MAX_LISTED: usize = 100;
const MAX_LINE: usize = 160;

/// The latest versions of the sources, as fetched for the update.
#[derive(Debug, Default)]
pub struct Latest {
    /// The directory the IEEE lists were downloaded to, each in a file of
    /// the name IEEE gives it.
    pub ieee: Option<PathBuf>,
    /// The directory what the API of endoflife.date gives for each product
    /// was downloaded to, in a file of the product's name.
    pub endoflife: Option<PathBuf>,
    /// The day those lists and files were downloaded, `YYYY-MM-DD`.
    pub date: String,
    /// The latest commit of each source whose originals are fetched.
    pub commits: BTreeMap<String, String>,
}

/// What an update changed.
#[derive(Debug)]
pub struct Updated {
    /// The files written, relative to the repository.
    pub paths: Vec<String>,
    /// The summary for the pull request, in Markdown.
    pub summary: String,
}

/// How one source moves.
#[derive(Debug, Default)]
struct SourceUpdate {
    /// What changed in it since `main`, one line each, in Markdown.
    notes: Vec<String>,
    /// The files of the candidate to write, relative to the repository.
    writes: Vec<(String, Vec<u8>)>,
}

/// A pack built in memory, read back.
struct Built {
    rules: BTreeMap<String, PackRule>,
    /// The parsers of `ua/regexes.json`, by list and then by `regex`.
    ua_parsers: BTreeMap<String, BTreeMap<String, Vec<Value>>>,
    dropped: Vec<Dropped>,
}

/// The lists of `ua/regexes.json`.
const UA_LISTS: [&str; 3] = ["user_agent_parsers", "os_parsers", "device_parsers"];
const UA_REGEXES: &str = "ua/regexes.json";

/// Moves the sources of the candidate to `latest` where that changes what
/// the build reads, and returns what changed. Returns `None`, having
/// written nothing, when the candidate already reads what `latest` holds.
///
/// `base` is a checkout of `main`, against whose sources the summary
/// judges. `candidate` is the checkout the updated sources are written
/// into and built from: the branch of the open update pull request, or
/// `base` itself when none is open. A source file is written from the
/// candidate's description of the source, so what people changed in it on
/// that branch, other than the version and the digests, stays.
///
/// A pack is built from the sources of `base` and from the candidate as it
/// becomes, and the summary compares the two.
///
/// # Errors
///
/// Returns an error if a list, product or commit of `latest` is missing or
/// not of its form, if a list or product has shrunk below
/// [`MIN_KEPT_PERCENT`] of its copy, if a source cannot be fetched, if the
/// candidate does not pass its checks or lacks a source of `base`, or if
/// either build fails. Nothing is written unless every check before the
/// second build passed.
pub fn update(
    base: &Path,
    candidate: &Path,
    cache: &Path,
    latest: &Latest,
) -> Result<Option<Updated>> {
    let before = Catalog::load(base)?;
    let old = build(&before, cache).context("building the pack of the current sources")?;
    let target = Catalog::load(candidate).context("reading the candidate")?;

    let mut updates = Vec::new();
    for source in &before.sources {
        let into = target
            .sources
            .iter()
            .find(|candidate| candidate.name == source.name)
            .with_context(|| format!("the candidate has no source {}", source.name))?;
        let update = if source.name == ieee::SOURCE {
            update_ieee(source, into, latest)?
        } else if source.name == endoflife::SOURCE {
            update_endoflife(source, into, latest)?
        } else if !fetched_files(&source.name).is_empty() {
            update_fetched(source, into, cache, latest)?
        } else {
            SourceUpdate::default()
        };
        updates.push(update);
    }
    if updates.iter().all(|update| update.writes.is_empty()) {
        return Ok(None);
    }

    let mut paths = Vec::new();
    for update in &updates {
        for (path, bytes) in &update.writes {
            write(&candidate.join(path), bytes)?;
            paths.push(path.clone());
        }
    }
    let after = Catalog::load(candidate)?;
    let new = build(&after, cache).context("building the pack of the updated sources")?;
    Ok(Some(Updated {
        paths,
        summary: summary(&updates, &before, &old, &new, &after),
    }))
}

fn build(catalog: &Catalog, cache: &Path) -> Result<Built> {
    let conversion = convert::convert(catalog, &convert::fetch_inputs(catalog, cache)?)?;
    let built = pack::build(
        catalog,
        conversion,
        Version::UNTAGGED,
        Timestamp::UNIX_EPOCH,
        None,
    )?;
    let pack = Pack::read(&built.pack)?;
    let regexes = pack
        .files
        .get(UA_REGEXES)
        .with_context(|| format!("the pack has no {UA_REGEXES}"))?;
    Ok(Built {
        rules: rules_by_id(&pack.files, pack.manifest.format)?,
        ua_parsers: ua_parsers(regexes).with_context(|| format!("reading {UA_REGEXES}"))?,
        dropped: built.dropped,
    })
}

/// Reads the parsers of `ua/regexes.json` by list and `regex`, the name a
/// parser has in the dropped list. Parsers that share a `regex` in one list
/// are kept together, in their order.
fn ua_parsers(bytes: &[u8]) -> Result<BTreeMap<String, BTreeMap<String, Vec<Value>>>> {
    let regexes: Value = serde_json::from_slice(bytes)?;
    let mut lists = BTreeMap::new();
    for list in UA_LISTS {
        let mut parsers: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        let entries = regexes
            .get(list)
            .and_then(Value::as_array)
            .with_context(|| format!("it has no list {list}"))?;
        for entry in entries {
            let regex = entry
                .get("regex")
                .and_then(Value::as_str)
                .with_context(|| format!("a parser of {list} has no `regex`"))?;
            parsers
                .entry(regex.to_owned())
                .or_default()
                .push(entry.clone());
        }
        lists.insert(list.to_owned(), parsers);
    }
    Ok(lists)
}

/// Moves the IEEE copies of the candidate, `into`, to the lists of
/// `latest`, as [`move_copies`] does. The notes say how the lists differ
/// from those of `main`, `source`.
fn update_ieee(source: &Source, into: &Source, latest: &Latest) -> Result<SourceUpdate> {
    let dir = latest
        .ieee
        .as_deref()
        .context("the IEEE lists were not given")?;
    let base = format!("{SOURCES_DIR}/{}", source.name);
    let mut notes = Vec::new();
    let mut copies = Vec::new();
    for registry in Registry::ALL {
        let file = registry.file();
        let path = dir.join(file);
        let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let new = ieee::parse_download(registry, &bytes)
            .with_context(|| format!("reading the {} list {}", registry.name(), path.display()))?;
        let copy = ieee::write_copy(&new);
        let current = source
            .copies
            .get(file)
            .with_context(|| format!("{base}/{COPIES_DIR}/{file} is not listed"))?;
        let old = ieee::parse_copy(registry, current)
            .with_context(|| format!("reading {base}/{COPIES_DIR}/{file}"))?;
        let kept = ieee::parse_copy(registry, &copy)?;
        let rows = kept.len();
        ensure!(
            rows * 100 >= old.len() * MIN_KEPT_PERCENT,
            "the {} list has {rows} rows, under {MIN_KEPT_PERCENT}% of the {} of the committed copy: it looks cut short",
            registry.name(),
            old.len()
        );
        if copy != *current {
            notes.push(ieee_note(registry, &old, &kept));
        }
        copies.push((file.to_owned(), copy));
    }
    let writes = move_copies(source, into, &latest.date, copies)?;
    Ok(SourceUpdate { notes, writes })
}

/// Moves the endoflife.date copies of the candidate, `into`, to the
/// products of `latest`, as [`move_copies`] does. The notes say how the
/// products differ from those of `main`, `source`.
fn update_endoflife(source: &Source, into: &Source, latest: &Latest) -> Result<SourceUpdate> {
    let dir = latest
        .endoflife
        .as_deref()
        .context("the products of endoflife.date were not given")?;
    let base = format!("{SOURCES_DIR}/{}", source.name);
    let mut notes = Vec::new();
    let mut copies = Vec::new();
    for product in endoflife::PRODUCTS {
        let path = dir.join(endoflife::download_file(product));
        let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let new = endoflife::parse_download(product, &bytes)
            .with_context(|| format!("reading the product {product} {}", path.display()))?;
        let copy = endoflife::write_copy(&new)?;
        let file = endoflife::copy_file(product);
        let current = source
            .copies
            .get(&file)
            .with_context(|| format!("{base}/{COPIES_DIR}/{file} is not listed"))?;
        let old = endoflife::parse_copy(current)
            .with_context(|| format!("reading {base}/{COPIES_DIR}/{file}"))?;
        ensure!(
            new.len() * 100 >= old.len() * MIN_KEPT_PERCENT,
            "the product {product} has {} releases, under {MIN_KEPT_PERCENT}% of the {} of the committed copy: it looks cut short",
            new.len(),
            old.len()
        );
        if copy != *current {
            notes.push(endoflife_note(product, &old, &new));
        }
        copies.push((file, copy));
    }
    let writes = move_copies(source, into, &latest.date, copies)?;
    Ok(SourceUpdate { notes, writes })
}

/// Says how a product changed: its releases, and those added, removed and
/// given another end of support.
fn endoflife_note(product: &str, old: &[endoflife::Release], new: &[endoflife::Release]) -> String {
    let days = |releases: &[endoflife::Release]| -> BTreeMap<String, Option<String>> {
        releases
            .iter()
            .map(|release| (release.release.clone(), release.eol.clone()))
            .collect()
    };
    let (old_days, new_days) = (days(old), days(new));
    let added = new_days
        .keys()
        .filter(|name| !old_days.contains_key(*name))
        .count();
    let removed = old_days
        .keys()
        .filter(|name| !new_days.contains_key(*name))
        .count();
    let moved = new_days
        .iter()
        .filter(|(name, day)| old_days.get(*name).is_some_and(|old| old != *day))
        .count();
    format!(
        "`{}` `{product}`: 판 {}개 → {}개, {added}개 더해짐, {removed}개 없어짐, {moved}개의 지원 종료일이 바뀜",
        endoflife::SOURCE,
        old.len(),
        new.len()
    )
}

/// Returns the files to write to move the committed copies of the
/// candidate, `into`, to `copies`, each given by name: none when it already
/// has them. When they are the copies of `main`, `source`, the candidate
/// goes back to `main`'s version; else it takes `date`.
fn move_copies(
    source: &Source,
    into: &Source,
    date: &str,
    copies: Vec<(String, Vec<u8>)>,
) -> Result<Vec<(String, Vec<u8>)>> {
    ensure!(is_iso_date(date), "{date:?} is not a date (YYYY-MM-DD)");
    let same = |described: &Source| {
        copies
            .iter()
            .all(|(file, copy)| described.copies.get(file) == Some(copy))
    };
    let mut writes = Vec::new();
    if same(into) {
        return Ok(writes);
    }
    let (version, files) = if same(source) {
        (source.version.as_str(), source.files.clone())
    } else {
        let mut files: Vec<_> = copies
            .iter()
            .map(|(file, copy)| SourceFile {
                name: file.clone(),
                sha256: sha256_hex(copy),
            })
            .collect();
        files.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        (date, files)
    };
    let base = format!("{SOURCES_DIR}/{}", source.name);
    for (file, copy) in copies {
        if into.copies.get(&file) != Some(&copy) {
            writes.push((format!("{base}/{COPIES_DIR}/{file}"), copy));
        }
    }
    let description = into
        .description(version, files)
        .context("writing source.json")?;
    writes.push((format!("{base}/{DESCRIPTION}"), description));
    Ok(writes)
}

/// Says how a list changed: its rows, and its prefixes added, removed and
/// assigned to another name.
fn ieee_note(registry: Registry, old: &[ieee::Assignment], new: &[ieee::Assignment]) -> String {
    let names = |rows: &[ieee::Assignment]| {
        let mut by_prefix: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for row in rows {
            by_prefix
                .entry(row.prefix.clone())
                .or_default()
                .insert(row.name.clone());
        }
        by_prefix
    };
    let (old_names, new_names) = (names(old), names(new));
    let added = new_names
        .keys()
        .filter(|prefix| !old_names.contains_key(*prefix))
        .count();
    let removed = old_names
        .keys()
        .filter(|prefix| !new_names.contains_key(*prefix))
        .count();
    let renamed = new_names
        .iter()
        .filter(|(prefix, names)| old_names.get(*prefix).is_some_and(|old| old != *names))
        .count();
    format!(
        "`{}` {}: {}행 → {}행, 접두사 {added}개 더해짐, {removed}개 없어짐, {renamed}개의 회사 이름이 바뀜",
        ieee::SOURCE,
        registry.name(),
        old.len(),
        new.len()
    )
}

/// Moves the pin of the candidate, `into`, to the latest commit of a
/// fetched source, unless what the build reads there is what it reads at
/// the candidate's pin. When it is what it reads at `main`'s, `source`'s,
/// the candidate goes back to that pin. The notes say which files differ
/// from `main`'s.
fn update_fetched(
    source: &Source,
    into: &Source,
    cache: &Path,
    latest: &Latest,
) -> Result<SourceUpdate> {
    let commit = latest
        .commits
        .get(&source.name)
        .with_context(|| format!("the latest commit of {} was not given", source.name))?;
    ensure!(
        is_commit(commit),
        "the latest commit of {} is {commit:?}, not a full commit hash",
        source.name
    );
    let read = fetched_files(&source.name);
    let licenses = license_files(&source.name);
    let paths: Vec<_> = read.iter().chain(licenses).copied().collect();
    // What the build reads of each file, so that a change it does not
    // read is no change.
    let at = |described: &Source, version: &str| -> Result<BTreeMap<String, Vec<u8>>> {
        let mut moved = described.clone();
        version.clone_into(&mut moved.version);
        let files = fetch_source(cache, &moved, &paths)?;
        Ok(files
            .into_iter()
            .map(|(path, bytes)| {
                let read = read_by_build(&source.name, &path, &bytes);
                (path, read)
            })
            .collect())
    };
    let new = at(source, commit)?;
    let old = if *commit == source.version {
        new.clone()
    } else {
        at(source, &source.version)?
    };

    let changed: Vec<_> = paths
        .iter()
        .filter(|path| old.get(**path) != new.get(**path))
        .collect();
    let mut notes = Vec::new();
    let read_changed: Vec<_> = changed.iter().filter(|path| read.contains(path)).collect();
    if !read_changed.is_empty() {
        notes.push(format!(
            "`{}`: 바뀐 파일 {}",
            source.name,
            code_list(read_changed.iter().map(|path| ***path))
        ));
    }
    let license_changed: Vec<_> = changed
        .iter()
        .filter(|path| licenses.contains(path))
        .collect();
    if !license_changed.is_empty() {
        notes.push(format!(
            "`{}`: 라이선스 파일 {}이 바뀌었습니다. `{SOURCES_DIR}/{}/NOTICE`와 `LICENSE`가 원천과 맞는지 사람이 확인하고 고쳐야 합니다.",
            source.name,
            code_list(license_changed.iter().map(|path| ***path)),
            source.name
        ));
    }

    let kept = if into.version == *commit {
        true
    } else if into.version == source.version && into.url == source.url {
        old == new
    } else {
        at(into, &into.version)? == new
    };
    let pin = if changed.is_empty() {
        &source.version
    } else {
        commit
    };
    let mut writes = Vec::new();
    if !kept && into.version != *pin {
        let description = into
            .description(pin, into.files.clone())
            .context("writing source.json")?;
        writes.push((
            format!("{SOURCES_DIR}/{}/{DESCRIPTION}", source.name),
            description,
        ));
    }
    Ok(SourceUpdate { notes, writes })
}

fn code_list<'a>(items: impl Iterator<Item = &'a str>) -> String {
    items
        .map(|item| format!("`{item}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Writes a file so that it is never there half-written.
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut partial = path.as_os_str().to_owned();
    partial.push(".partial");
    fs::write(&partial, bytes)
        .and_then(|()| fs::rename(&partial, path))
        .with_context(|| format!("writing {}", path.display()))
}

/// The text the pull request body starts with.
pub const REOPEN_NOTICE: &str = "**리뷰하기 전에 이 PR을 닫았다가 다시 열어 주세요.** 이 PR은 원천 갱신 작업이 기본 `GITHUB_TOKEN`으로 열고 고치므로, 필수 검사(`CI Gate`, `Markdown`, `Validate PR title`)가 저절로 돌지 않습니다. 닫았다 다시 열면 그 검사들이 돕니다. 갱신 작업이 이 PR을 고칠 때마다 다시 닫았다 열어야 하고, 그 전에 한 승인은 새 차이를 보지 않은 것이므로 다시 검토해야 합니다.";

fn summary(
    updates: &[SourceUpdate],
    before: &Catalog,
    old: &Built,
    new: &Built,
    after: &Catalog,
) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "{REOPEN_NOTICE}\n");
    let _ = writeln!(
        text,
        "주 1회 원천 갱신 작업이 원천의 최신 판을 받아, 빌드가 읽는 것이 바뀐 원천만 옮겼습니다. 아래의 견줌은 가장 높은 릴리스가 아니라 `main`의 원천으로 만든 팩과 이 PR의 원천으로 만든 팩 사이의 것입니다. 머지는 사람이 합니다.\n"
    );

    let _ = writeln!(text, "## 원천\n");
    let _ = writeln!(text, "| 원천 | 이전 판 | 새 판 |\n| --- | --- | --- |");
    // Every source the candidate holds at another version than `main`,
    // including one an earlier run moved on the branch of the pull request.
    let versions = |catalog: &Catalog| -> BTreeMap<String, String> {
        catalog
            .sources
            .iter()
            .map(|source| (source.name.clone(), source.version.clone()))
            .collect()
    };
    let (from, to) = (versions(before), versions(after));
    for (name, version) in &to {
        let old = from.get(name).map_or("(없음)", String::as_str);
        if old != version {
            let _ = writeln!(text, "| `{name}` | `{old}` | `{version}` |");
        }
    }
    let _ = writeln!(text);
    for note in updates.iter().flat_map(|update| &update.notes) {
        let _ = writeln!(text, "- {note}");
    }

    let _ = writeln!(text, "\n## 규칙\n");
    let changes = rule_changes(&old.rules, &new.rules);
    let file_of = |id: &String| {
        new.rules
            .get(id)
            .or_else(|| old.rules.get(id))
            .map(|(file, _)| *file)
            .unwrap_or_default()
    };
    let _ = writeln!(
        text,
        "| 파일 | 더해짐 | 바뀜 | 없어짐 |\n| --- | --- | --- | --- |"
    );
    for file in id_files(FORMAT) {
        let count = |ids: &[String]| ids.iter().filter(|id| file_of(id) == file).count();
        let counts = [
            count(&changes.added),
            count(&changes.changed),
            count(&changes.removed),
        ];
        if counts != [0; 3] {
            let [added, changed, removed] = counts;
            let _ = writeln!(text, "| `{file}` | {added} | {changed} | {removed} |");
        }
    }
    for list in UA_LISTS {
        let [added, changed, removed] = ua_changes(old, new, list);
        if [added, changed, removed] != [0; 3] {
            let _ = writeln!(
                text,
                "| `{UA_REGEXES}` `{list}` | {added} | {changed} | {removed} |"
            );
        }
    }
    let _ = writeln!(
        text,
        "\n뺀 목록(`dropped.jsonl`)의 항목: {}개 → {}개",
        old.dropped.len(),
        new.dropped.len()
    );

    let _ = writeln!(
        text,
        "\n`{UA_REGEXES}`의 파서는 목록과 `regex`로 셉니다. 같은 `regex`의 파서가 다른 값으로 바뀌면 바뀐 것입니다."
    );

    let unmapped = |built: &Built| -> BTreeSet<(String, Unmapped)> {
        built
            .dropped
            .iter()
            .flat_map(|entry| {
                entry
                    .unmapped
                    .iter()
                    .map(|name| (entry.source.clone(), name.clone()))
            })
            .collect()
    };
    let before = unmapped(old);
    let (releases, newly): (Vec<_>, Vec<_>) = unmapped(new)
        .into_iter()
        .filter(|name| !before.contains(name))
        .partition(|(source, _)| source == endoflife::SOURCE);
    let in_lines = |names: Vec<(String, Unmapped)>| -> Vec<String> {
        names
            .into_iter()
            .map(|(source, Unmapped { table, name })| format!("{source}\t{table}\t{name}"))
            .collect()
    };
    section(
        &mut text,
        "새로 대응이 없어진 이름",
        "원천, 그 이름을 대응할 대응표, 원천의 이름입니다. 대응을 더하려면 이 PR에 대응표의 행을 더하는 커밋을 올립니다.",
        &in_lines(newly),
    );
    section(
        &mut text,
        "새로 모르는 버전이 된 판",
        &format!(
            "`main`의 원천에서는 없었거나 알던 판으로, 지원 종료일 행을 만들지 못했습니다. 줄마다 원천, 그 판을 모르는 표, 원천의 제품과 판입니다. 행을 만들려면 이 PR에 `normalize.jsonl`의 버전이나 `{EOL_MAP}`의 행을 더하는 커밋을 올립니다."
        ),
        &in_lines(releases),
    );

    let (lost, moved) = oui_changes(old, new, after);
    section(
        &mut text,
        "제조사를 잃은 접두사",
        "`main`의 원천에서는 제조사가 있었으나 이 PR의 원천에서는 없는 접두사입니다. 줄마다 목록과 접두사, 이전 제조사, IEEE가 지금 적은 회사 이름입니다.",
        &lost,
    );
    section(
        &mut text,
        "제조사가 바뀐 접두사",
        "줄마다 목록과 접두사, 이전 제조사, 새 제조사입니다.",
        &moved,
    );
    text
}

/// Returns how many parsers of a list of `ua/regexes.json` were added,
/// changed and removed, each told by its `regex`.
fn ua_changes(old: &Built, new: &Built, list: &str) -> [usize; 3] {
    let empty = BTreeMap::new();
    let old = old.ua_parsers.get(list).unwrap_or(&empty);
    let new = new.ua_parsers.get(list).unwrap_or(&empty);
    let added = new.keys().filter(|regex| !old.contains_key(*regex)).count();
    let removed = old.keys().filter(|regex| !new.contains_key(*regex)).count();
    let changed = new
        .iter()
        .filter(|(regex, parsers)| old.get(*regex).is_some_and(|before| before != *parsers))
        .count();
    [added, changed, removed]
}

/// Returns the OUI prefixes that lost their vendor and those whose vendor
/// changed, one line each.
fn oui_changes(old: &Built, new: &Built, after: &Catalog) -> (Vec<String>, Vec<String>) {
    let vendor = |rule: &PackRule| -> Option<(String, String)> {
        let (file, cells) = rule;
        if *file != RuleFile::Oui.name() {
            return None;
        }
        let text = |cell: &str| cells.get(cell).and_then(Value::as_str).map(str::to_owned);
        Some((text("prefix")?, text("vendor")?))
    };
    let names = current_ieee_names(after);
    let mut lost = Vec::new();
    let mut moved = Vec::new();
    for (id, rule) in &old.rules {
        let Some((prefix, before)) = vendor(rule) else {
            continue;
        };
        let registry = registry_of(&prefix);
        match new.rules.get(id).and_then(vendor) {
            None => {
                let now = names
                    .get(&prefix.to_ascii_uppercase())
                    .map_or_else(|| "(목록에 없음)".to_owned(), |names| names.join(" / "));
                lost.push(format!(
                    "{registry} {}\t{before}\t{now}",
                    prefix.to_ascii_uppercase()
                ));
            }
            Some((_, after)) if after != before => {
                moved.push(format!(
                    "{registry} {}\t{before}\t{after}",
                    prefix.to_ascii_uppercase()
                ));
            }
            Some(_) => {}
        }
    }
    (lost, moved)
}

fn registry_of(prefix: &str) -> &'static str {
    Registry::ALL
        .into_iter()
        .find(|registry| usize::from(registry.bits() / 4) == prefix.len())
        .map_or("?", Registry::name)
}

/// Returns the company names of every prefix in the committed copies.
fn current_ieee_names(catalog: &Catalog) -> BTreeMap<String, Vec<String>> {
    let mut names: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let Some(source) = catalog
        .sources
        .iter()
        .find(|source| source.name == ieee::SOURCE)
    else {
        return names;
    };
    for registry in Registry::ALL {
        let rows = source
            .copies
            .get(registry.file())
            .and_then(|bytes| ieee::parse_copy(registry, bytes).ok())
            .unwrap_or_default();
        for row in rows {
            names.entry(row.prefix).or_default().push(row.name);
        }
    }
    names
}

/// Writes a section whose entries come from the sources, in a code block,
/// so that nothing in them becomes a mention, a link or Markdown.
fn section(text: &mut String, title: &str, about: &str, lines: &[String]) {
    let _ = writeln!(text, "\n## {title}\n");
    if lines.is_empty() {
        let _ = writeln!(text, "없음");
        return;
    }
    let _ = writeln!(text, "{about} 모두 {}개입니다.\n", lines.len());
    let shown: Vec<_> = lines
        .iter()
        .take(MAX_LISTED)
        .map(|line| {
            let line = line.replace(['\r', '\n'], " ");
            match line.char_indices().nth(MAX_LINE) {
                Some((end, _)) => format!("{}…", line.get(..end).unwrap_or_default()),
                None => line,
            }
        })
        .collect();
    let body = shown.join("\n");
    let fence = "`".repeat(longest_backtick_run(&body).max(2) + 1);
    let _ = writeln!(text, "{fence}text\n{body}\n{fence}");
    if lines.len() > MAX_LISTED {
        let _ = writeln!(
            text,
            "\n그 밖에 {}개가 더 있습니다.",
            lines.len() - MAX_LISTED
        );
    }
}

fn longest_backtick_run(text: &str) -> usize {
    let mut longest = 0;
    let mut run = 0;
    for char in text.chars() {
        if char == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    longest
}

/// Reads the arguments that give the latest commits: `name=commit` each.
///
/// # Errors
///
/// Returns an error if one is not of that form, or a source is given twice.
pub fn parse_commits(args: &[String]) -> Result<BTreeMap<String, String>> {
    let mut commits = BTreeMap::new();
    for arg in args {
        let Some((name, commit)) = arg.split_once('=') else {
            bail!("{arg:?} is not name=commit");
        };
        if commits.insert(name.to_owned(), commit.to_owned()).is_some() {
            bail!("the commit of {name} is given twice");
        }
    }
    Ok(commits)
}
