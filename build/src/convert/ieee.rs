//! The IEEE registry of MAC address prefixes: its lists as IEEE publishes
//! them, the copies committed under `sources/ieee-ra/files/`, and the
//! `oui.jsonl` rules made of them.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};

use crate::{
    catalog::{Converted, Dropped, SourceRule, Unmapped},
    csv,
    maps::{Maps, VENDOR_MAP},
    rows::{OuiRule, Rule},
    sources::Source,
    vocab::{Grade, PrefixBits},
};

/// The name of the source in `sources/`.
pub const SOURCE: &str = "ieee-ra";
/// The header of a list as IEEE publishes it.
const DOWNLOAD_HEADER: [&str; 4] = [
    "Registry",
    "Assignment",
    "Organization Name",
    "Organization Address",
];
/// The header of a committed copy, which leaves out the addresses.
const COPY_HEADER: [&str; 2] = ["Assignment", "Organization Name"];
/// Names IEEE writes for a prefix that no manufacturer holds.
const NOT_MANUFACTURERS: [&str; 2] = ["Private", "IEEE Registration Authority"];

/// One of the three lists of the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Registry {
    /// MA-L, the 24-bit prefixes.
    MaL,
    /// MA-M, the 28-bit prefixes.
    MaM,
    /// MA-S, the 36-bit prefixes.
    MaS,
}

impl Registry {
    /// Every list.
    pub const ALL: [Self; 3] = [Self::MaL, Self::MaM, Self::MaS];

    /// Returns the name IEEE gives the list, as in its `Registry` column.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::MaL => "MA-L",
            Self::MaM => "MA-M",
            Self::MaS => "MA-S",
        }
    }

    /// Returns the name of the list's file, at IEEE and in `files/` alike.
    #[must_use]
    pub fn file(self) -> &'static str {
        match self {
            Self::MaL => "oui.csv",
            Self::MaM => "mam.csv",
            Self::MaS => "oui36.csv",
        }
    }

    /// Returns the length of the list's prefixes in bits.
    #[must_use]
    pub fn bits(self) -> u8 {
        match self {
            Self::MaL => 24,
            Self::MaM => 28,
            Self::MaS => 36,
        }
    }

    fn digits(self) -> usize {
        usize::from(self.bits() / 4)
    }
}

/// A prefix and a company IEEE has assigned it to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Assignment {
    /// The prefix in uppercase hexadecimal digits, as IEEE writes it.
    pub(crate) prefix: String,
    /// The company's name, without whitespace around it.
    pub(crate) name: String,
}

/// Reads a list as IEEE publishes it.
///
/// # Errors
///
/// Returns an error if the list is not UTF-8 CSV with IEEE's header, or if
/// a row is not of `registry`, has another number of cells, a prefix of
/// another form or no company name.
pub(crate) fn parse_download(registry: Registry, bytes: &[u8]) -> Result<Vec<Assignment>> {
    let records = parse_csv(bytes, &DOWNLOAD_HEADER)?;
    records
        .into_iter()
        .enumerate()
        .map(|(index, record)| {
            let row = index + 2;
            let [list, prefix, name, _address] = <[String; 4]>::try_from(record)
                .map_err(|_| anyhow::anyhow!("row {row} does not have four cells"))?;
            ensure!(
                list == registry.name(),
                "row {row} is of {list:?}, not {}",
                registry.name()
            );
            assignment(registry, prefix, &name).with_context(|| format!("row {row}"))
        })
        .collect()
}

/// Reads a committed copy, which must be in the order and form
/// [`write_copy`] gives it.
///
/// # Errors
///
/// Returns an error if the copy is not in that form.
pub(crate) fn parse_copy(registry: Registry, bytes: &[u8]) -> Result<Vec<Assignment>> {
    let records = parse_csv(bytes, &COPY_HEADER)?;
    let assignments = records
        .into_iter()
        .enumerate()
        .map(|(index, record)| {
            let row = index + 2;
            let [prefix, name] = <[String; 2]>::try_from(record)
                .map_err(|_| anyhow::anyhow!("row {row} does not have two cells"))?;
            assignment(registry, prefix, &name).with_context(|| format!("row {row}"))
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        assignments.windows(2).all(|pair| pair[0] < pair[1]),
        "the rows are not in prefix and name order, each once"
    );
    ensure!(
        write_copy(&assignments) == bytes,
        "the copy is not written in the form the build writes it"
    );
    Ok(assignments)
}

/// Writes the copy of a list: its prefixes and company names without their
/// addresses, in prefix and name order, each pair once.
pub(crate) fn write_copy(assignments: &[Assignment]) -> Vec<u8> {
    let mut sorted = assignments.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut text = String::new();
    csv::write_record(&mut text, &COPY_HEADER);
    for Assignment { prefix, name } in &sorted {
        csv::write_record(&mut text, &[prefix, name]);
    }
    text.into_bytes()
}

fn parse_csv(bytes: &[u8], header: &[&str]) -> Result<Vec<Vec<String>>> {
    let text = std::str::from_utf8(bytes).context("the list is not UTF-8")?;
    let mut records = csv::parse(text)?.into_iter();
    let first = records.next().context("the list is empty")?;
    ensure!(first == header, "the header is {first:?}, not {header:?}");
    Ok(records.collect())
}

fn assignment(registry: Registry, prefix: String, name: &str) -> Result<Assignment> {
    ensure!(
        prefix.len() == registry.digits()
            && prefix
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'A'..=b'F')),
        "the prefix {prefix:?} is not {} uppercase hexadecimal digits",
        registry.digits()
    );
    let name = name.trim();
    if name.is_empty() {
        bail!("the prefix {prefix} has no company name");
    }
    Ok(Assignment {
        prefix,
        name: name.to_owned(),
    })
}

/// Converts the committed copies into `oui.jsonl` rules.
///
/// A prefix becomes a rule when every company it is assigned to maps to one
/// vendor; the `id` comes from the prefix. Any other prefix is dropped.
///
/// # Errors
///
/// Returns an error if a copy is missing or not in the form the build
/// writes.
pub fn convert(source: &Source, maps: &Maps) -> Result<Converted> {
    let mut rules = Vec::new();
    let mut dropped = Vec::new();
    for registry in Registry::ALL {
        let file = registry.file();
        let bytes = source
            .copies
            .get(file)
            .with_context(|| format!("sources/{SOURCE}/files/{file} is not listed"))?;
        let assignments = parse_copy(registry, bytes)
            .with_context(|| format!("reading sources/{SOURCE}/files/{file}"))?;
        let mut by_prefix: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for Assignment { prefix, name } in &assignments {
            by_prefix.entry(prefix).or_default().push(name);
        }
        let bits = PrefixBits::try_from(registry.bits())
            .map_err(anyhow::Error::msg)
            .context("a registry's prefix length")?;
        for (prefix, names) in by_prefix {
            let rule = format!("{} {prefix}", registry.name());
            match vendor_of(&names, maps) {
                Ok(vendor) => rules.push(SourceRule {
                    name: rule,
                    rule: Rule::Oui(OuiRule {
                        id: format!("oui-{}", prefix.to_ascii_lowercase()),
                        prefix: prefix.to_ascii_lowercase(),
                        bits,
                        vendor: vendor.to_owned(),
                        grade: Grade::Medium,
                    }),
                }),
                Err((reason, unmapped)) => dropped.push(Dropped {
                    source: SOURCE.to_owned(),
                    rule,
                    field: None,
                    reason,
                    unmapped,
                }),
            }
        }
    }
    Ok(Converted {
        source: SOURCE.to_owned(),
        rules,
        eol: Vec::new(),
        dropped,
        samples: Vec::new(),
    })
}

/// Returns the one vendor every name maps to, or why there is none and
/// which names have no mapping.
fn vendor_of<'a>(names: &[&str], maps: &'a Maps) -> Result<&'a str, (String, Vec<Unmapped>)> {
    let mut vendors = Vec::new();
    let mut unmapped = Vec::new();
    let mut not_manufacturers = Vec::new();
    for name in names {
        if NOT_MANUFACTURERS.contains(name) {
            not_manufacturers.push(*name);
        } else if let Some(vendor) = maps.vendor(SOURCE, name) {
            vendors.push(vendor);
        } else {
            unmapped.push(Unmapped {
                table: VENDOR_MAP,
                name: (*name).to_owned(),
            });
        }
    }
    vendors.sort_unstable();
    vendors.dedup();
    match (
        vendors.as_slice(),
        unmapped.is_empty(),
        not_manufacturers.is_empty(),
    ) {
        ([vendor], true, true) => Ok(vendor),
        _ if names.len() > 1 => Err((
            format!("the prefix is assigned to {names:?}, which do not all map to one vendor"),
            unmapped,
        )),
        _ if !not_manufacturers.is_empty() => Err((
            format!("{:?} is not a manufacturer", names.join(", ")),
            unmapped,
        )),
        _ => Err((
            format!("{VENDOR_MAP} does not map {:?}", names.join(", ")),
            unmapped,
        )),
    }
}
