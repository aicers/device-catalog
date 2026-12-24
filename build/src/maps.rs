//! The tables that map the names a source uses to the names of the pack,
//! and the user agents that show what ua-parser gives.
//!
//! None of these tables is put in the pack.

use std::collections::{HashMap, hash_map::Entry};

use anyhow::Context;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::{
    catalog::{Located, Names, missing_name},
    convert::endoflife,
    problem::Problem,
    rows::{compile_pattern, present},
    vocab::{DeviceType, OsFamily},
};

pub(crate) const VENDOR_MAP: &str = "vendor_map.jsonl";
pub(crate) const OS_MAP: &str = "os_map.jsonl";
pub(crate) const DEVICE_TYPE_MAP: &str = "device_type_map.jsonl";
pub(crate) const EOL_MAP: &str = "eol_map.jsonl";
pub(crate) const UA_SAMPLES: &str = "ua_samples.jsonl";

/// A row of `vendor_map.jsonl`: a company name of a source, and the vendor
/// it is.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VendorMapRow {
    pub source: String,
    pub name: String,
    pub vendor: String,
}

/// A row of `os_map.jsonl`: what an operating system a source describes
/// with Recog's `os.vendor`, `os.family` and `os.product` is.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OsMapRow {
    pub source: String,
    #[serde(
        rename = "os.vendor",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub vendor: Option<String>,
    #[serde(
        rename = "os.family",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub family: Option<String>,
    #[serde(
        rename = "os.product",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub product: Option<String>,
    pub os_family: OsFamily,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_name: Option<String>,
}

/// A row of `device_type_map.jsonl`: a kind of device a source names, and
/// the `device_type` it is.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceTypeMapRow {
    pub source: String,
    pub name: String,
    pub device_type: DeviceType,
}

/// A row of `eol_map.jsonl`: which OS name, and which versions of it, the
/// releases of a product of endoflife.date are.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EolMapRow {
    pub source: String,
    pub product: String,
    /// A regular expression for the whole name of a release. Its capture
    /// group, if it has one, holds the version.
    pub release: String,
    /// Not there when the releases are not taken.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_name: Option<String>,
    /// Whether a release is also every minor version of its version.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub minor_versions: Option<bool>,
    /// What is put after the version the capture group finds, as it is.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub version_suffix: Option<String>,
}

/// A row of `ua_samples.jsonl`: a user agent, and the families ua-parser
/// gives for it with the pinned uap-core.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UaSampleRow {
    pub user_agent: String,
    pub families: UaFamilies,
}

/// The families ua-parser gives for a user agent. One that is not there is
/// not compared.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UaFamilies {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub user_agent: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub os: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub device: Option<String>,
}

/// What Recog says of an operating system: `os.vendor`, `os.family` and
/// `os.product`, each where it gives a fixed value.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct OsKey {
    pub(crate) vendor: Option<String>,
    pub(crate) family: Option<String>,
    pub(crate) product: Option<String>,
}

impl OsKey {
    /// Returns the key as the dropped list and `os_map.jsonl` spell it.
    pub(crate) fn describe(&self) -> String {
        let cells: Vec<_> = [
            ("os.vendor", &self.vendor),
            ("os.family", &self.family),
            ("os.product", &self.product),
        ]
        .into_iter()
        .filter_map(|(cell, value)| Some(format!("{cell}={:?}", value.as_deref()?)))
        .collect();
        cells.join(", ")
    }
}

/// An operating system as the pack names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OsMapping {
    pub(crate) family: OsFamily,
    pub(crate) name: Option<String>,
}

/// Every mapping table, read and checked.
#[derive(Debug, Default)]
pub struct Maps {
    pub(crate) vendors: Vec<Located<VendorMapRow>>,
    pub(crate) oses: Vec<Located<OsMapRow>>,
    pub(crate) device_types: Vec<Located<DeviceTypeMapRow>>,
    pub(crate) eol: Vec<Located<EolMapRow>>,
    pub(crate) ua_samples: Vec<Located<UaSampleRow>>,
    vendor_index: HashMap<(String, String), String>,
    os_index: HashMap<(String, OsKey), OsMapping>,
    device_type_index: HashMap<(String, String), DeviceType>,
}

impl Maps {
    pub(crate) fn new(
        vendors: Vec<Located<VendorMapRow>>,
        oses: Vec<Located<OsMapRow>>,
        device_types: Vec<Located<DeviceTypeMapRow>>,
        eol: Vec<Located<EolMapRow>>,
        ua_samples: Vec<Located<UaSampleRow>>,
    ) -> Self {
        let vendor_index = vendors
            .iter()
            .map(|row| {
                let VendorMapRow {
                    source,
                    name,
                    vendor,
                } = &row.value;
                ((source.clone(), name.clone()), vendor.clone())
            })
            .collect();
        let os_index = oses
            .iter()
            .map(|row| {
                let row = &row.value;
                let mapping = OsMapping {
                    family: row.os_family,
                    name: row.os_name.clone(),
                };
                ((row.source.clone(), os_key(row)), mapping)
            })
            .collect();
        let device_type_index = device_types
            .iter()
            .map(|row| {
                let row = &row.value;
                ((row.source.clone(), row.name.clone()), row.device_type)
            })
            .collect();
        Self {
            vendors,
            oses,
            device_types,
            eol,
            ua_samples,
            vendor_index,
            os_index,
            device_type_index,
        }
    }

    /// Returns the vendor a company name of `source` maps to.
    pub(crate) fn vendor(&self, source: &str, name: &str) -> Option<&str> {
        self.vendor_index
            .get(&(source.to_owned(), name.to_owned()))
            .map(String::as_str)
    }

    /// Returns the operating system a description of `source` maps to.
    pub(crate) fn os(&self, source: &str, key: &OsKey) -> Option<&OsMapping> {
        self.os_index.get(&(source.to_owned(), key.clone()))
    }

    /// Returns the `device_type` a kind of device of `source` maps to.
    pub(crate) fn device_type(&self, source: &str, name: &str) -> Option<DeviceType> {
        self.device_type_index
            .get(&(source.to_owned(), name.to_owned()))
            .copied()
    }

    /// Returns the rows for the releases of a product of `source`, in the
    /// table's order.
    pub(crate) fn eol_rows<'a>(
        &'a self,
        source: &'a str,
        product: &'a str,
    ) -> impl Iterator<Item = &'a EolMapRow> {
        self.eol
            .iter()
            .map(|row| &row.value)
            .filter(move |row| row.source == source && row.product == product)
    }

    /// Checks the rows by themselves, against each other and against the
    /// names of `normalize.jsonl`.
    pub(crate) fn check(
        &self,
        names: &Names<'_>,
        is_source: impl Fn(&str) -> bool,
        problems: &mut Vec<Problem>,
    ) {
        let mut source_problem = |location: &crate::problem::Location, source: &str| {
            if !is_source(source) {
                problems.push(Problem::new(
                    location.clone(),
                    format!("source {source:?} is not in sources/"),
                ));
            }
        };
        for row in &self.vendors {
            source_problem(&row.location, &row.value.source);
        }
        for row in &self.oses {
            source_problem(&row.location, &row.value.source);
        }
        for row in &self.device_types {
            source_problem(&row.location, &row.value.source);
        }
        for row in &self.eol {
            source_problem(&row.location, &row.value.source);
        }

        let mut seen = HashMap::new();
        for Located { location, value } in &self.vendors {
            let mut messages = Vec::new();
            if !is_name(&value.name) {
                messages.push("`name` is empty or has spaces around it".to_owned());
            }
            if !names.vendors.contains(value.vendor.as_str()) {
                messages.push(missing_name("vendor", &value.vendor));
            }
            once(
                &mut seen,
                (&value.source, &value.name),
                location,
                &mut messages,
            );
            problems.extend(
                messages
                    .into_iter()
                    .map(|m| Problem::new(location.clone(), m)),
            );
        }

        let mut seen = HashMap::new();
        for Located { location, value } in &self.oses {
            let mut messages = Vec::new();
            if value.family.is_none() && value.product.is_none() {
                messages.push("one of `os.family` and `os.product` is required".to_owned());
            }
            for (cell, text) in [
                ("os.vendor", &value.vendor),
                ("os.family", &value.family),
                ("os.product", &value.product),
            ] {
                if text.as_deref().is_some_and(|text| !is_name(text)) {
                    messages.push(format!("`{cell}` is empty or has spaces around it"));
                }
            }
            if let Some(os_name) = &value.os_name {
                match names.os_names.get(os_name.as_str()) {
                    None => messages.push(missing_name("OS name", os_name)),
                    Some(family) if *family != value.os_family => messages.push(format!(
                        "`os_family` is not the family of {os_name:?}, which is {:?}",
                        family.as_str()
                    )),
                    Some(_) => {}
                }
            }
            once(
                &mut seen,
                (&value.source, os_key(value)),
                location,
                &mut messages,
            );
            problems.extend(
                messages
                    .into_iter()
                    .map(|m| Problem::new(location.clone(), m)),
            );
        }

        let mut seen = HashMap::new();
        for Located { location, value } in &self.device_types {
            let mut messages = Vec::new();
            if !is_name(&value.name) {
                messages.push("`name` is empty or has spaces around it".to_owned());
            }
            once(
                &mut seen,
                (&value.source, &value.name),
                location,
                &mut messages,
            );
            problems.extend(
                messages
                    .into_iter()
                    .map(|m| Problem::new(location.clone(), m)),
            );
        }

        let mut seen = HashMap::new();
        for Located { location, value } in &self.eol {
            let mut messages = Vec::new();
            if !endoflife::PRODUCTS.contains(&value.product.as_str()) {
                messages.push(format!(
                    "product {:?} is not one the build takes",
                    value.product
                ));
            }
            if let Some(os_name) = &value.os_name
                && !names.os_names.contains_key(os_name.as_str())
            {
                messages.push(missing_name("OS name", os_name));
            }
            let mut groups = 0;
            match compile_release(&value.release) {
                Ok(regex) => groups = regex.captures_len() - 1,
                Err(error) => messages.push(format!("{error:#}")),
            }
            if value.release.is_empty() {
                messages.push("`release` is empty".to_owned());
            }
            if groups > 1 {
                messages.push("`release` has more than one capture group".to_owned());
            }
            let version_cell = [
                ("minor_versions", value.minor_versions.is_some()),
                ("version_suffix", value.version_suffix.is_some()),
            ]
            .into_iter()
            .find_map(|(cell, is_there)| is_there.then_some(cell));
            if value.os_name.is_none() && (groups > 0 || version_cell.is_some()) {
                messages.push("a version needs an `os_name`".to_owned());
            } else if groups == 0
                && let Some(cell) = version_cell
            {
                messages.push(format!(
                    "`{cell}` needs a capture group of `release` for the version"
                ));
            }
            if value.minor_versions.is_some() && value.version_suffix.is_some() {
                messages
                    .push("`version_suffix` and `minor_versions` do not go together".to_owned());
            }
            if value
                .version_suffix
                .as_ref()
                .is_some_and(|suffix| suffix.trim().is_empty())
            {
                messages.push("`version_suffix` is blank".to_owned());
            }
            once(
                &mut seen,
                (&value.source, &value.product, &value.release),
                location,
                &mut messages,
            );
            problems.extend(
                messages
                    .into_iter()
                    .map(|m| Problem::new(location.clone(), m)),
            );
        }

        for Located { location, value } in &self.ua_samples {
            let UaFamilies {
                user_agent,
                os,
                device,
            } = &value.families;
            if value.user_agent.is_empty() {
                problems.push(Problem::new(location.clone(), "`user_agent` is empty"));
            }
            if value.families == UaFamilies::default() {
                problems.push(Problem::new(location.clone(), "`families` is empty"));
            }
            if [user_agent, os, device]
                .iter()
                .any(|family| family.as_deref().is_some_and(str::is_empty))
            {
                problems.push(Problem::new(location.clone(), "a family is empty"));
            }
        }
    }
}

/// Compiles the `release` of an `eol_map.jsonl` row, which must match the
/// whole name of a release.
pub(crate) fn compile_release(release: &str) -> anyhow::Result<Regex> {
    // By itself first, so that a stray parenthesis cannot close the group
    // around it.
    compile_pattern("release", release).map_err(|error| anyhow::anyhow!("{error}"))?;
    Regex::new(&format!("^(?:{release})$")).context("`release` does not compile as a whole name")
}

fn os_key(row: &OsMapRow) -> OsKey {
    OsKey {
        vendor: row.vendor.clone(),
        family: row.family.clone(),
        product: row.product.clone(),
    }
}

/// Returns whether `text` is not empty and has no whitespace around it.
fn is_name(text: &str) -> bool {
    !text.is_empty() && text.trim() == text
}

/// Records that `key` is at `location`, or says where it already was.
fn once<'a, K: std::hash::Hash + Eq + std::fmt::Debug>(
    seen: &mut HashMap<K, &'a crate::problem::Location>,
    key: K,
    location: &'a crate::problem::Location,
    messages: &mut Vec<String>,
) {
    match seen.entry(key) {
        Entry::Occupied(first) => messages.push(format!(
            "{:?} is already mapped at {}",
            first.key(),
            first.get()
        )),
        Entry::Vacant(entry) => {
            entry.insert(location);
        }
    }
}
