//! The hand-written tables, the rules converted from sources, and the
//! checks both must pass.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    path::Path,
};

use serde::Serialize;

use crate::{
    host::{self, HOST_OS, HOST_VENDOR},
    maps::{DEVICE_TYPE_MAP, EOL_MAP, Maps, OS_MAP, UA_SAMPLES, VENDOR_MAP},
    pack::to_jsonl,
    problem::{Location, Problem, Problems},
    rows::{
        EolRow, Evidence, HostOsRow, HostVendorRow, NormalizeKind, NormalizeRow, ProductRow, Rule,
        RuleFile, evidence_problems, parse_exact,
    },
    sources::{self, Source},
    vocab::{Grade, OsFamily, is_product},
};

pub(crate) const TABLES_DIR: &str = "tables";
const NORMALIZE: &str = "normalize.jsonl";
const PRODUCTS: &str = "products.jsonl";
/// The file of the OS end of support rows, in the pack and in `tables/`
/// alike.
pub(crate) const EOL: &str = "eol.jsonl";

/// The rule files that are also hand-written tables. The rest come from
/// sources alone.
const RULE_TABLES: [RuleFile; 6] = [
    RuleFile::Dhcp,
    RuleFile::Syn,
    RuleFile::Ssdp,
    RuleFile::Mdns,
    RuleFile::Roles,
    RuleFile::UaMap,
];

/// A value and the place it was read from.
#[derive(Clone, Debug)]
pub(crate) struct Located<T> {
    pub(crate) location: Location,
    pub(crate) value: T,
}

/// What the repository holds: its tables and its pinned sources.
#[derive(Debug)]
pub struct Catalog {
    pub(crate) rules: Vec<Located<Rule>>,
    pub(crate) normalize: Vec<Located<NormalizeRow>>,
    pub(crate) products: Vec<Located<ProductRow>>,
    pub(crate) eol: Vec<Located<EolRow>>,
    pub(crate) host_os: Vec<Located<HostOsRow>>,
    pub(crate) host_vendor: Vec<Located<HostVendorRow>>,
    pub(crate) maps: Maps,
    pub(crate) sources: Vec<Source>,
}

/// A rule converted from a public source.
#[derive(Clone, Debug)]
pub struct SourceRule {
    /// What the source calls the rule.
    pub name: String,
    pub rule: Rule,
}

/// A release of a public source, and the day its support ends.
#[derive(Clone, Debug)]
pub struct SourceEol {
    /// What the source calls the release.
    pub name: String,
    pub os_name: String,
    /// Which versions of the OS name the release is. Without it, the
    /// release is the OS name as a whole.
    pub version: Option<ReleaseVersion>,
    /// The day, or `None` when the source gives none.
    pub eol: Option<String>,
}

/// The versions of an OS name a release of a source is.
#[derive(Clone, Debug)]
pub struct ReleaseVersion {
    pub text: String,
    /// Whether the release is also every version that adds a dot and more
    /// to `text`.
    pub minors: bool,
}

impl ReleaseVersion {
    /// Returns whether the release is `version` of its OS name. Sources
    /// write `21h2` for `21H2`, so the case of letters does not count.
    fn covers(&self, version: &str) -> bool {
        version
            .split_at_checked(self.text.len())
            .is_some_and(|(start, rest)| {
                start.eq_ignore_ascii_case(&self.text)
                    && (rest.is_empty() || (self.minors && rest.starts_with('.')))
            })
    }
}

/// The outcome of converting one source.
#[derive(Clone, Debug)]
pub struct Converted {
    /// The source's name in `sources/`.
    pub source: String,
    pub rules: Vec<SourceRule>,
    /// The releases whose end of support the source gives.
    pub eol: Vec<SourceEol>,
    /// What the conversion itself left out.
    pub dropped: Vec<Dropped>,
    /// The examples the source gives for its rules, which the rules of the
    /// pack must read without giving one cell two values at one grade.
    pub samples: Vec<Sample>,
}

/// A text a source gives as an example of one of its rules.
#[derive(Clone, Debug)]
pub struct Sample {
    /// The rule file whose rules read the text. Only `ssdp.jsonl`, whose
    /// rules are a pattern alone, is checked.
    pub file: RuleFile,
    /// The source's name for the rule the text is an example of.
    pub rule: String,
    pub text: String,
}

/// An entry of the dropped list: a source rule left out of the pack, or
/// one of its cells left empty, or a release of a source that gives no end of
/// support row.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Dropped {
    pub source: String,
    pub rule: String,
    /// The emptied cell. Not there when the whole rule was dropped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub reason: String,
    /// The names of the source that no mapping table maps, or releases whose
    /// version `normalize.jsonl` does not have, which are why the entry is
    /// there. Not written to the list.
    #[serde(skip)]
    pub unmapped: Vec<Unmapped>,
}

/// A name of a source that a mapping table does not map, or a release whose
/// version `normalize.jsonl` does not have.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Unmapped {
    /// The table that has no row for it.
    pub table: &'static str,
    /// The name, as the source writes it.
    pub name: String,
}

/// What the rules of the tables and the sources come to, checked.
#[derive(Debug)]
pub(crate) struct Merged {
    /// Every rule, in `id` order.
    pub(crate) rules: Vec<Rule>,
    /// The rows of the pack's `normalize.jsonl`: those of the table, then
    /// the versions the source rules add.
    pub(crate) normalize: Vec<NormalizeRow>,
    /// The end of support rows, in `id` order.
    pub(crate) eol: Vec<EolRow>,
    /// The rows of `host_os.jsonl`, in `id` order.
    pub(crate) host_os: Vec<HostOsRow>,
    /// The rows of `host_vendor.jsonl`, in `id` order.
    pub(crate) host_vendor: Vec<HostVendorRow>,
    pub(crate) dropped: Vec<Dropped>,
}

impl Dropped {
    /// Writes the dropped list, one entry to a line.
    ///
    /// # Errors
    ///
    /// Returns an error if an entry cannot be written as JSON.
    pub fn to_jsonl(entries: &[Self]) -> anyhow::Result<Vec<u8>> {
        to_jsonl(entries.iter())
    }
}

impl Catalog {
    /// Reads and checks the tables and sources of the repository at
    /// `root`.
    ///
    /// # Errors
    ///
    /// Returns the problems found. One in a row of a table has its file and
    /// line. One with no row to point to, such as a problem under
    /// `sources/`, a missing or unknown file or a missing `os_family` row,
    /// has only the file or directory.
    ///
    /// These are not always all the problems there are: what the rows say
    /// is checked only when every table and source could be read and parsed.
    /// A version of `eol.jsonl` or `host_os.jsonl` that `normalize.jsonl`
    /// does not have is not one of them: a source rule may add it, which only
    /// a build can tell.
    pub fn load(root: &Path) -> Result<Self, Problems> {
        let mut problems = Vec::new();
        check_table_names(root, &mut problems);

        let mut rules = Vec::new();
        for file in RULE_TABLES {
            rules.extend(read_table(root, file.name(), &mut problems, |row| {
                Rule::parse(file, row)
            }));
        }
        let normalize = read_table(root, NORMALIZE, &mut problems, parse_exact);
        let products = read_table(root, PRODUCTS, &mut problems, parse_exact);
        let maps = Maps::new(
            read_table(root, VENDOR_MAP, &mut problems, parse_exact),
            read_table(root, OS_MAP, &mut problems, parse_exact),
            read_table(root, DEVICE_TYPE_MAP, &mut problems, parse_exact),
            read_table(root, EOL_MAP, &mut problems, parse_exact),
            read_table(root, UA_SAMPLES, &mut problems, parse_exact),
        );
        let eol = read_table(root, EOL, &mut problems, EolRow::parse);
        let host_os = read_table(root, HOST_OS, &mut problems, HostOsRow::parse);
        let host_vendor = read_table(root, HOST_VENDOR, &mut problems, HostVendorRow::parse);
        let sources = sources::load(root, &mut problems);
        // A row that could not be read would make the checks below blame
        // the rows that refer to it.
        Problems::check(problems)?;

        let catalog = Self {
            rules,
            normalize,
            products,
            eol,
            host_os,
            host_vendor,
            maps,
            sources,
        };
        let mut problems = Vec::new();
        let mut check_evidence = |location: &Location, evidence: &[Evidence]| {
            let messages = evidence_problems(evidence, |name| catalog.has_source(name));
            problems.extend(at(location, messages));
        };
        for rule in &catalog.rules {
            check_evidence(&rule.location, rule.value.evidence());
        }
        for row in &catalog.eol {
            check_evidence(&row.location, &row.value.evidence);
        }
        for row in &catalog.host_os {
            check_evidence(&row.location, &row.value.evidence);
        }
        for row in &catalog.host_vendor {
            check_evidence(&row.location, &row.value.evidence);
        }
        for rule in &catalog.rules {
            if let Err(error) = rule.value.compile() {
                problems.push(Problem::new(rule.location.clone(), error.to_string()));
            }
        }
        catalog.check_products(&mut problems);
        let names = Names::collect(&catalog.normalize, &mut problems);
        check_rules(&catalog.rules, &names, &mut problems);
        check_eol(&catalog.eol, &names, &mut problems);
        host::check_vendors(&catalog.host_vendor, &names, &mut problems);
        host::check_oses(&catalog.host_os, &names, &mut problems);
        catalog.check_ids(&catalog.rules, &catalog.eol, &mut problems);
        catalog
            .maps
            .check(&names, |name| catalog.has_source(name), &mut problems);
        for row in &catalog.products {
            if !names.products.contains(row.value.product.as_str()) {
                problems.push(Problem::new(
                    row.location.clone(),
                    missing_name("product", &row.value.product),
                ));
            }
        }
        Problems::check(problems)?;
        Ok(catalog)
    }

    /// Returns the pinned sources, in name order.
    #[must_use]
    pub fn sources(&self) -> &[Source] {
        &self.sources
    }

    /// Returns the mapping tables.
    #[must_use]
    pub fn maps(&self) -> &Maps {
        &self.maps
    }

    /// Returns the product a product name of `source` maps to.
    pub(crate) fn product(&self, source: &str, name: &str) -> Option<&str> {
        self.products
            .iter()
            .find(|row| row.value.source == source && row.value.name == name)
            .map(|row| row.value.product.as_str())
    }

    pub(crate) fn has_source(&self, name: &str) -> bool {
        self.sources.iter().any(|source| source.name == name)
    }

    /// Checks that no two rows of the files of the pack whose rows have an
    /// `id` have the same one, given its rules and end of support rows.
    fn check_ids(
        &self,
        rules: &[Located<Rule>],
        eol: &[Located<EolRow>],
        problems: &mut Vec<Problem>,
    ) {
        let rules = rules.iter().map(|row| (row.value.id(), &row.location));
        let eol = eol.iter().map(|row| (row.value.id.as_str(), &row.location));
        let host_os = self
            .host_os
            .iter()
            .map(|row| (row.value.id.as_str(), &row.location));
        let host_vendor = self
            .host_vendor
            .iter()
            .map(|row| (row.value.id.as_str(), &row.location));
        let mut seen = HashMap::new();
        for (id, location) in rules.chain(eol).chain(host_os).chain(host_vendor) {
            if let Some(first) = seen.insert(id, location) {
                problems.push(Problem::new(
                    location.clone(),
                    format!("id {id:?} is already used at {first}"),
                ));
            }
        }
    }

    fn check_products(&self, problems: &mut Vec<Problem>) {
        let mut seen = HashMap::new();
        for row in &self.products {
            let ProductRow { source, name, .. } = &row.value;
            if !self.has_source(source) {
                problems.push(Problem::new(
                    row.location.clone(),
                    format!("source {source:?} is not in sources/"),
                ));
            }
            if name.trim().is_empty() {
                problems.push(Problem::new(row.location.clone(), "`name` is empty"));
            }
            if let Some(first) = seen.insert((source, name), &row.location) {
                problems.push(Problem::new(
                    row.location.clone(),
                    format!("{source:?} {name:?} is already mapped at {first}"),
                ));
            }
        }
    }

    /// Merges the hand-written rules with the rules converted from
    /// sources, and checks the whole.
    ///
    /// A source rule whose regular expression does not compile is dropped;
    /// a hand-written one never gets this far. A source rule's OS version
    /// that `normalize.jsonl` does not have under its OS name is added to
    /// the pack's names before they are checked, so an end of support row
    /// may be of a version only a source rule gives. The releases of a
    /// source become end of support rows as [`source_eol`] says. Rules come
    /// back in `id` order, and the added names in name and version order,
    /// so the order a source lists its rules in does not matter.
    pub(crate) fn merge(&self, converted: Vec<Converted>) -> Result<Merged, Problems> {
        let mut problems = Vec::new();
        let mut rules = self.rules.clone();
        let mut dropped = Vec::new();
        let mut versions = BTreeSet::new();
        let mut samples = Vec::new();
        let mut releases = Vec::new();
        for Converted {
            source,
            rules: source_rules,
            eol: source_releases,
            dropped: left_out,
            samples: examples,
        } in converted
        {
            samples.extend(examples.into_iter().map(|sample| (source.clone(), sample)));
            if !self.has_source(&source) {
                problems.push(Problem::file(
                    format!("sources/{source}"),
                    "rules were converted from a source that is not there",
                ));
            }
            dropped.extend(left_out);
            releases.extend(
                source_releases
                    .into_iter()
                    .map(|release| (source.clone(), release)),
            );
            for SourceRule { name, rule } in source_rules {
                match rule.compile() {
                    Ok(_) => {
                        if let Some(result) = rule.result()
                            && let (Some(os_name), Some(version)) =
                                (&result.os_name, &result.os_version)
                        {
                            versions.insert((os_name.clone(), version.clone()));
                        }
                        rules.push(Located {
                            location: Location::SourceRule {
                                source: source.clone(),
                                rule: name,
                            },
                            value: rule,
                        });
                    }
                    Err(error) => dropped.push(Dropped {
                        source: source.clone(),
                        rule: name,
                        field: None,
                        reason: error.to_string(),
                        unmapped: Vec::new(),
                    }),
                }
            }
        }

        let mut normalize = self.normalize.clone();
        let written: BTreeSet<_> = self
            .normalize
            .iter()
            .filter(|row| row.value.kind == NormalizeKind::OsVersion)
            .filter_map(|row| Some((row.value.os_name.clone()?, row.value.value.clone())))
            .collect();
        for (os_name, version) in versions.difference(&written) {
            normalize.push(Located {
                location: Location::SourceVersion {
                    os_name: os_name.clone(),
                    version: version.clone(),
                },
                value: NormalizeRow {
                    kind: NormalizeKind::OsVersion,
                    value: version.clone(),
                    family: None,
                    os_name: Some(os_name.clone()),
                    display: None,
                },
            });
        }

        let names = Names::collect(&normalize, &mut problems);
        check_rules(&rules, &names, &mut problems);
        let (from_sources, left_out) = source_eol(&releases, &self.eol, &names);
        dropped.extend(left_out);
        let mut eol = self.eol.clone();
        eol.extend(from_sources);
        check_eol(&eol, &names, &mut problems);
        self.check_ids(&rules, &eol, &mut problems);
        let of_eol = self.eol.iter().map(|row| {
            let EolRow {
                os_name,
                os_version,
                ..
            } = &row.value;
            (&row.location, os_name, os_version)
        });
        let of_hosts = self.host_os.iter().map(|row| {
            let HostOsRow {
                os_name,
                os_version,
                ..
            } = &row.value;
            (&row.location, os_name, os_version)
        });
        check_versions(of_eol.chain(of_hosts), &names, &mut problems);
        check_samples(&rules, &samples, &mut problems);
        Problems::check(problems)?;

        let mut rules: Vec<_> = rules.into_iter().map(|rule| rule.value).collect();
        rules.sort_unstable_by(|a, b| a.id().cmp(b.id()));
        let mut eol: Vec<_> = eol.into_iter().map(|row| row.value).collect();
        eol.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        let mut host_os: Vec<_> = self.host_os.iter().map(|row| row.value.clone()).collect();
        host_os.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        let mut host_vendor: Vec<_> = self
            .host_vendor
            .iter()
            .map(|row| row.value.clone())
            .collect();
        host_vendor.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        dropped.sort_unstable();
        Ok(Merged {
            rules,
            normalize: normalize.into_iter().map(|row| row.value).collect(),
            eol,
            host_os,
            host_vendor,
            dropped,
        })
    }
}

pub(crate) fn at(location: &Location, messages: Vec<String>) -> impl Iterator<Item = Problem> {
    messages
        .into_iter()
        .map(|message| Problem::new(location.clone(), message))
}

pub(crate) fn missing_name(kind: &str, value: &str) -> String {
    format!("{kind} {value:?} is not in {NORMALIZE}")
}

fn missing_version(os_name: &str, version: &str) -> String {
    format!("{version:?} is not a version of {os_name:?} in {NORMALIZE}")
}

/// Refuses files in `tables/` the build does not read, so that a
/// misspelled name is not silently left out of the pack. A missing table
/// is reported where it is read.
fn check_table_names(root: &Path, problems: &mut Vec<Problem>) {
    let entries = match sources::list_dir(&root.join(TABLES_DIR)) {
        Ok(entries) => entries,
        Err(error) => {
            problems.push(Problem::file(TABLES_DIR, error.to_string()));
            return;
        }
    };
    let known: BTreeSet<_> = RULE_TABLES
        .iter()
        .map(|file| file.name())
        .chain([
            NORMALIZE,
            PRODUCTS,
            EOL,
            HOST_OS,
            HOST_VENDOR,
            VENDOR_MAP,
            OS_MAP,
            DEVICE_TYPE_MAP,
            EOL_MAP,
            UA_SAMPLES,
        ])
        .collect();
    for name in entries.keys().filter(|name| !known.contains(name.as_str())) {
        problems.push(Problem::file(
            format!("{TABLES_DIR}/{name}"),
            "not a table of the format",
        ));
    }
}

fn read_table<T>(
    root: &Path,
    name: &str,
    problems: &mut Vec<Problem>,
    parse: impl Fn(&[u8]) -> serde_json::Result<T>,
) -> Vec<Located<T>> {
    let file = format!("{TABLES_DIR}/{name}");
    let bytes = match fs::read(root.join(&file)) {
        Ok(bytes) => bytes,
        Err(error) => {
            problems.push(Problem::file(file, error.to_string()));
            return Vec::new();
        }
    };
    let mut rows = Vec::new();
    for (index, line) in lines(&bytes).enumerate() {
        let location = Location::Line {
            file: file.clone(),
            line: index + 1,
        };
        if line.trim_ascii().is_empty() {
            problems.push(Problem::new(location, "the line is blank"));
            continue;
        }
        match parse(line) {
            Ok(value) => rows.push(Located { location, value }),
            Err(error) => {
                // serde_json counts lines inside the row, which is always 1.
                let message = error.to_string();
                let message = message.replace(" at line 1 column ", " at column ");
                problems.push(Problem::new(location, message));
            }
        }
    }
    rows
}

/// Returns the lines of a `.jsonl` file. The last newline ends the last
/// line and does not start another.
pub(crate) fn lines(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes
        .split_inclusive(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\n").unwrap_or(line))
}

/// The names `normalize.jsonl` defines.
pub(crate) struct Names<'a> {
    /// Each OS name with its family.
    pub(crate) os_names: BTreeMap<&'a str, OsFamily>,
    /// Each OS name with a version of it.
    pub(crate) os_versions: BTreeSet<(&'a str, &'a str)>,
    pub(crate) vendors: BTreeSet<&'a str>,
    pub(crate) products: BTreeSet<&'a str>,
}

impl<'a> Names<'a> {
    fn collect(rows: &'a [Located<NormalizeRow>], problems: &mut Vec<Problem>) -> Self {
        let mut names = Self {
            os_names: BTreeMap::new(),
            os_versions: BTreeSet::new(),
            vendors: BTreeSet::new(),
            products: BTreeSet::new(),
        };
        let mut families = BTreeSet::new();
        let mut seen = HashMap::new();
        for Located { location, value } in rows {
            problems.extend(at(location, normalize_problems(value)));
            let key = (value.kind, value.os_name.as_deref(), value.value.as_str());
            if let Some(first) = seen.insert(key, location) {
                problems.push(Problem::new(
                    location.clone(),
                    format!("{:?} is already defined at {first}", value.value),
                ));
            }
            match value.kind {
                NormalizeKind::OsFamily => {
                    families.insert(value.value.as_str());
                }
                NormalizeKind::OsName => {
                    if let Some(family) = value.family {
                        names.os_names.insert(&value.value, family);
                    }
                }
                NormalizeKind::OsVersion => {
                    if let Some(os_name) = &value.os_name {
                        names.os_versions.insert((os_name, &value.value));
                    }
                }
                NormalizeKind::Vendor => {
                    names.vendors.insert(&value.value);
                }
                NormalizeKind::Product => {
                    names.products.insert(&value.value);
                }
            }
        }
        for family in OsFamily::ALL {
            if !families.contains(family.as_str()) {
                problems.push(Problem::file(
                    format!("{TABLES_DIR}/{NORMALIZE}"),
                    format!("no `os_family` row for {:?}", family.as_str()),
                ));
            }
        }
        for Located { location, value } in rows {
            if let (NormalizeKind::OsVersion, Some(os_name)) = (value.kind, &value.os_name)
                && !names.os_names.contains_key(os_name.as_str())
            {
                problems.push(Problem::new(
                    location.clone(),
                    missing_name("OS name", os_name),
                ));
            }
        }
        names
    }
}

/// Returns what is wrong with a `normalize.jsonl` row taken by itself.
fn normalize_problems(row: &NormalizeRow) -> Vec<String> {
    let mut problems = Vec::new();
    let mut require = |holds: bool, message: &str| {
        if !holds {
            problems.push(message.to_owned());
        }
    };
    require(
        !row.value.is_empty() && row.value.trim() == row.value,
        "`value` is empty or has spaces around it",
    );
    require(
        (row.kind == NormalizeKind::OsName) == row.family.is_some(),
        "`family` is required on an `os_name` row and only there",
    );
    require(
        (row.kind == NormalizeKind::OsVersion) == row.os_name.is_some(),
        "`os_name` is required on an `os_version` row and only there",
    );
    require(
        row.display
            .as_ref()
            .is_none_or(|text| !text.trim().is_empty()),
        "`display` is empty",
    );
    match row.kind {
        NormalizeKind::OsFamily => {
            require(
                OsFamily::ALL
                    .iter()
                    .any(|family| family.as_str() == row.value),
                &format!("{:?} is not an OS family", row.value),
            );
            require(
                row.display.is_some(),
                "`display` is required on an `os_family` row",
            );
        }
        NormalizeKind::Product => require(
            is_product(&row.value),
            "a product must have the form vendor:product",
        ),
        NormalizeKind::OsName | NormalizeKind::OsVersion | NormalizeKind::Vendor => {}
    }
    problems
}

/// Checks rules by themselves and against the names.
/// Whether their regular expressions compile is checked before this.
fn check_rules(rules: &[Located<Rule>], names: &Names<'_>, problems: &mut Vec<Problem>) {
    for Located { location, value } in rules {
        problems.extend(at(location, value.problems()));
        problems.extend(at(location, name_problems(value, names)));
        if let Rule::Ssh(rule) = value
            && let Some(group) = rule.version_group
            && let Ok(Some(regex)) = value.compile()
            && !(1..regex.captures_len()).contains(&group)
        {
            problems.push(Problem::new(
                location.clone(),
                format!("`version_group` {group} is not a capture group of `pattern`"),
            ));
        }
    }
}

/// Says what an end of support row is of.
fn eol_subject(os_name: &str, version: Option<&str>) -> String {
    match version {
        Some(version) => format!("version {version:?} of {os_name:?}"),
        None => format!("{os_name:?} without a version"),
    }
}

/// Makes the end of support rows of the releases of the sources, each given
/// with its source's name, and lists the releases that give none.
///
/// A row is of an OS name, or of one version of it that `names` has, and
/// its day is the latest of the releases that are that version. There is
/// none where one of those has no day, or where a row of `written`, the
/// hand-written ones, is of the same. The `id` comes from the names of the
/// source and the OS and from the version alone, so that a new day changes
/// the row and not its `id`.
fn source_eol(
    releases: &[(String, SourceEol)],
    written: &[Located<EolRow>],
    names: &Names<'_>,
) -> (Vec<Located<EolRow>>, Vec<Dropped>) {
    let written: BTreeMap<_, _> = written
        .iter()
        .map(|row| {
            let EolRow {
                os_name,
                os_version,
                ..
            } = &row.value;
            ((os_name.as_str(), os_version.as_deref()), &row.location)
        })
        .collect();
    let mut dropped = Vec::new();
    let mut drop = |source: &str, release: &SourceEol, reason, unmapped| {
        dropped.push(Dropped {
            source: source.to_owned(),
            rule: release.name.clone(),
            field: None,
            reason,
            unmapped,
        });
    };

    let mut groups: BTreeMap<(&str, &str, Option<&str>), Vec<&SourceEol>> = BTreeMap::new();
    for (source, release) in releases {
        let os_name = release.os_name.as_str();
        let Some(version) = &release.version else {
            groups
                .entry((source, os_name, None))
                .or_default()
                .push(release);
            continue;
        };
        let mut known = false;
        for (_, covered) in names
            .os_versions
            .iter()
            .filter(|(name, known)| *name == os_name && version.covers(known))
        {
            known = true;
            groups
                .entry((source, os_name, Some(covered)))
                .or_default()
                .push(release);
        }
        if !known {
            let unmapped = Unmapped {
                table: NORMALIZE,
                name: release.name.clone(),
            };
            drop(
                source,
                release,
                missing_version(os_name, &version.text),
                vec![unmapped],
            );
        }
    }

    let mut rows = Vec::new();
    for ((source, os_name, version), releases) in groups {
        let subject = eol_subject(os_name, version);
        if let Some(undated) = releases.iter().find(|release| release.eol.is_none()) {
            for release in &releases {
                let reason = if release.eol.is_none() {
                    format!("the source gives no day the support of {subject} ends")
                } else {
                    format!("{:?}, also {subject}, has no day", undated.name)
                };
                drop(source, release, reason, Vec::new());
            }
            continue;
        }
        if let Some(location) = written.get(&(os_name, version)) {
            for release in &releases {
                let reason = format!("{subject} has a hand-written row at {location}");
                drop(source, release, reason, Vec::new());
            }
            continue;
        }
        // ISO dates are in the order of their days.
        let Some(eol) = releases
            .iter()
            .filter_map(|release| release.eol.as_ref())
            .max()
        else {
            continue;
        };
        let mut id = format!("{source}-{}", os_name.to_lowercase().replace(' ', "-"));
        if let Some(version) = version {
            id.push('/');
            id.push_str(version);
        }
        rows.push(Located {
            location: Location::SourceEol {
                source: source.to_owned(),
                os_name: os_name.to_owned(),
                version: version.map(str::to_owned),
            },
            value: EolRow {
                id,
                os_name: os_name.to_owned(),
                os_version: version.map(str::to_owned),
                eol: eol.clone(),
                evidence: Vec::new(),
            },
        });
    }
    (rows, dropped)
}

/// Checks the end of support rows by themselves, against each other and
/// against the OS names. A row without a version is for every version of its
/// name, so it must have the day of each of them that has a row. Whether a
/// version is one of its OS name is for [`check_versions`].
fn check_eol(rows: &[Located<EolRow>], names: &Names<'_>, problems: &mut Vec<Problem>) {
    let mut seen = HashMap::new();
    for Located { location, value } in rows {
        problems.extend(at(location, value.problems()));
        if !names.os_names.contains_key(value.os_name.as_str()) {
            problems.push(Problem::new(
                location.clone(),
                missing_name("OS name", &value.os_name),
            ));
        }
        let version = value.os_version.as_deref();
        if let Some(first) = seen.insert((value.os_name.as_str(), version), location) {
            let subject = eol_subject(&value.os_name, version);
            problems.push(Problem::new(
                location.clone(),
                format!("{subject} already has a row at {first}"),
            ));
        }
    }
    for Located { location, value } in rows.iter().filter(|row| row.value.os_version.is_none()) {
        if let Some(other) = rows.iter().find(|row| {
            row.value.os_name == value.os_name
                && row.value.os_version.is_some()
                && row.value.eol != value.eol
        }) {
            let subject = eol_subject(&other.value.os_name, other.value.os_version.as_deref());
            problems.push(Problem::new(
                location.clone(),
                format!(
                    "a row without a version is for every version, but its `eol` {:?} is not the {:?} of {subject} at {}",
                    value.eol, other.value.eol, other.location
                ),
            ));
        }
    }
}

/// Checks that the version of each hand-written row, if it has one, is one of
/// its OS name, given the names of the pack with the versions of the source
/// rules. A row is given by its place, its OS name and its version.
fn check_versions<'a>(
    rows: impl Iterator<Item = (&'a Location, &'a String, &'a Option<String>)>,
    names: &Names<'_>,
    problems: &mut Vec<Problem>,
) {
    for (location, os_name, version) in rows {
        if let Some(version) = version
            && !names
                .os_versions
                .contains(&(os_name.as_str(), version.as_str()))
        {
            problems.push(Problem::new(
                location.clone(),
                missing_version(os_name, version),
            ));
        }
    }
}

/// Checks that the rules of `ssdp.jsonl` that match a source's example,
/// taken together, give no cell two values at one grade. REview takes every
/// rule that matches, and leaves a cell empty when the highest grade that
/// fills it gives it more than one value.
fn check_samples(
    rules: &[Located<Rule>],
    samples: &[(String, Sample)],
    problems: &mut Vec<Problem>,
) {
    // A rule whose pattern does not compile is reported where it is read.
    let ssdp: Vec<_> = rules
        .iter()
        .filter_map(|rule| match &rule.value {
            Rule::Ssdp(ssdp) => Some((ssdp, rule.value.compile().ok().flatten()?)),
            _ => None,
        })
        .collect();
    for (source, sample) in samples {
        if sample.file != RuleFile::Ssdp {
            continue;
        }
        // The rules that fill each cell, by grade and value.
        let mut cells: BTreeMap<(Grade, String), BTreeMap<String, Vec<&str>>> = BTreeMap::new();
        for (rule, regex) in &ssdp {
            if !regex.is_match(&sample.text) {
                continue;
            }
            let Ok(serde_json::Value::Object(result)) = serde_json::to_value(&rule.result) else {
                continue;
            };
            for (cell, value) in result {
                cells
                    .entry((rule.grade, cell))
                    .or_default()
                    .entry(value.to_string())
                    .or_default()
                    .push(&rule.id);
            }
        }
        for ((grade, cell), values) in cells {
            if values.len() < 2 {
                continue;
            }
            let given: Vec<_> = values
                .into_iter()
                .map(|(value, mut ids)| {
                    ids.sort_unstable();
                    format!("{value} from {}", ids.join(", "))
                })
                .collect();
            problems.push(Problem::new(
                Location::SourceRule {
                    source: source.clone(),
                    rule: sample.rule.clone(),
                },
                format!(
                    "the {} rules that match its example {:?} give `{cell}` {}, all at grade {}",
                    RuleFile::Ssdp.name(),
                    sample.text,
                    given.join(" and "),
                    grade.as_str()
                ),
            ));
        }
    }
}

/// Returns which names a rule uses against `normalize.jsonl`.
fn name_problems(rule: &Rule, names: &Names<'_>) -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(vendor) = rule.vendor()
        && !names.vendors.contains(vendor)
    {
        problems.push(missing_name("vendor", vendor));
    }
    if let Some(product) = rule.product()
        && !names.products.contains(product)
    {
        problems.push(missing_name("product", product));
    }
    let Some(result) = rule.result() else {
        return problems;
    };
    match (&result.os_name, &result.os_version) {
        (None, Some(_)) => problems.push("`os_version` needs an `os_name`".to_owned()),
        (Some(os_name), os_version) => match names.os_names.get(os_name.as_str()) {
            None => problems.push(missing_name("OS name", os_name)),
            Some(family) => {
                if result.os_family.is_some_and(|given| given != *family) {
                    problems.push(format!(
                        "`os_family` is not the family of {os_name:?}, which is {:?}",
                        family.as_str()
                    ));
                }
                if let Some(version) = os_version
                    && !names
                        .os_versions
                        .contains(&(os_name.as_str(), version.as_str()))
                {
                    problems.push(missing_version(os_name, version));
                }
            }
        },
        (None, None) => {}
    }
    problems
}
