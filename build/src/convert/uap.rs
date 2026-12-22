//! ua-parser's uap-core: its `regexes.yaml`, made into the pack's
//! `ua/regexes.json`, and the check that `ua_map.jsonl` and the uap-core
//! rows of `products.jsonl` name families, and OS versions, ua-parser
//! gives.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use ua_parser::{Extractor, Regexes, device, os, user_agent};

use crate::{
    catalog::{Catalog, Converted, Dropped},
    problem::{Problem, Problems},
    rows::Rule,
    vocab::UaField,
};

/// The name of the source in `sources/`.
pub const SOURCE: &str = "uap-core";
/// The file taken, and the file the license is in.
pub(crate) const FILES: [&str; 1] = ["regexes.yaml"];
pub(crate) const LICENSE_FILES: [&str; 1] = ["LICENSE"];

/// One parser of `regexes.yaml`: its regular expression and replacements.
type Entry = BTreeMap<String, String>;

/// The three lists of `regexes.yaml`.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RegexesFile {
    user_agent_parsers: Vec<Entry>,
    os_parsers: Vec<Entry>,
    device_parsers: Vec<Entry>,
}

/// The lists, by the name `regexes.yaml` gives them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum List {
    UserAgent,
    Os,
    Device,
}

impl List {
    fn name(self) -> &'static str {
        match self {
            Self::UserAgent => "user_agent_parsers",
            Self::Os => "os_parsers",
            Self::Device => "device_parsers",
        }
    }

    /// Returns why ua-parser cannot take `entry` into an extractor, if it
    /// cannot.
    fn refusal(self, entry: &Entry) -> Option<String> {
        let value = match serde_json::to_value(entry) {
            Ok(value) => value,
            Err(error) => return Some(error.to_string()),
        };
        let outcome = match self {
            Self::UserAgent => user_agent::Parser::deserialize(&value)
                .map_err(|error| error.to_string())
                .and_then(|parser| {
                    user_agent::Builder::new()
                        .push(parser)
                        .map_err(|error| error.to_string())?
                        .build()
                        .map(drop)
                        .map_err(|error| error.to_string())
                }),
            Self::Os => os::Parser::deserialize(&value)
                .map_err(|error| error.to_string())
                .and_then(|parser| {
                    os::Builder::new()
                        .push(parser)
                        .map_err(|error| error.to_string())?
                        .build()
                        .map(drop)
                        .map_err(|error| error.to_string())
                }),
            Self::Device => device::Parser::deserialize(&value)
                .map_err(|error| error.to_string())
                .and_then(|parser| {
                    device::Builder::new()
                        .push(parser)
                        .map_err(|error| error.to_string())?
                        .build()
                        .map(drop)
                        .map_err(|error| error.to_string())
                }),
        };
        outcome.err()
    }
}

/// Returns the name the dropped list and evidence give a parser: its list
/// and its regular expression, as in `os_parsers (Windows NT 10\.0)`.
pub(crate) fn entry_name(list: &str, entry: &Entry) -> String {
    format!(
        "{list} {}",
        entry.get("regex").map(String::as_str).unwrap_or_default()
    )
}

/// Converts `regexes.yaml` into the content of `ua/regexes.json`, leaving
/// out the parsers ua-parser cannot use, and checks the families and OS
/// versions the tables name against the user agents of `ua_samples.jsonl`.
///
/// # Errors
///
/// Returns an error if the file is missing or not of uap-core's form, if
/// ua-parser cannot make an extractor of the result, or, as [`Problems`],
/// if a table names a family or an OS version no sample shows ua-parser
/// giving.
pub(crate) fn convert(
    catalog: &Catalog,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(Converted, Value)> {
    let [path] = FILES;
    let bytes = files
        .get(path)
        .with_context(|| format!("{SOURCE} has no {path}"))?;
    let text =
        std::str::from_utf8(bytes).with_context(|| format!("{SOURCE} {path} is not UTF-8"))?;
    let file: RegexesFile =
        serde_saphyr::from_str(text).with_context(|| format!("reading {SOURCE} {path}"))?;

    let mut dropped = Vec::new();
    let mut keep = |list: List, entries: Vec<Entry>| -> Vec<Entry> {
        entries
            .into_iter()
            .filter(|entry| {
                let reason = if entry.contains_key("regex") {
                    list.refusal(entry)
                        .map(|reason| format!("ua-parser cannot use it: {reason}"))
                } else {
                    Some("it has no `regex`".to_owned())
                };
                if let Some(reason) = &reason {
                    dropped.push(Dropped {
                        source: SOURCE.to_owned(),
                        rule: entry_name(list.name(), entry),
                        field: None,
                        reason: reason.clone(),
                        unmapped: Vec::new(),
                    });
                }
                reason.is_none()
            })
            .collect()
    };
    let kept = RegexesFile {
        user_agent_parsers: keep(List::UserAgent, file.user_agent_parsers),
        os_parsers: keep(List::Os, file.os_parsers),
        device_parsers: keep(List::Device, file.device_parsers),
    };
    let regexes = serde_json::to_value(&kept).context("writing ua/regexes.json")?;

    // Read back the way the pack's readers read it.
    let json = serde_json::to_string(&regexes).context("writing ua/regexes.json")?;
    let parsed: Regexes<'_> =
        serde_json::from_str(&json).context("ua-parser cannot read ua/regexes.json")?;
    let extractor = Extractor::try_from(parsed)
        .map_err(|error| anyhow::anyhow!("ua-parser cannot make an extractor: {error}"))?;
    check_families(catalog, &extractor)?;

    Ok((
        Converted {
            source: SOURCE.to_owned(),
            rules: Vec::new(),
            eol: Vec::new(),
            dropped,
            samples: Vec::new(),
        },
        regexes,
    ))
}

/// Checks that ua-parser gives each sample the families written for it, and
/// that every family `ua_map.jsonl` and the uap-core rows of
/// `products.jsonl` name is one a sample shows it giving. A row of
/// `ua_map.jsonl` with an `os_major` needs one sample that shows the family
/// and has the row's version too.
fn check_families(catalog: &Catalog, extractor: &Extractor<'_>) -> Result<(), Problems> {
    let mut problems = Vec::new();
    let mut shown = BTreeSet::new();
    // Each OS family a sample shows, with the `major` and `minor` ua-parser
    // gives beside it.
    let mut shown_versions = Vec::new();
    for sample in &catalog.maps.ua_samples {
        let (user_agent, os, device) = extractor.extract(&sample.value.user_agent);
        let families = &sample.value.families;
        if let Some(os) = &os
            && families.os.as_deref() == Some(&*os.os)
        {
            shown_versions.push((os.os.clone(), os.major.clone(), os.minor.clone()));
        }
        let found = [
            (
                "user_agent",
                user_agent.map(|value| value.family.into_owned()),
            ),
            ("os", os.map(|value| value.os.into_owned())),
            ("device", device.map(|value| value.device.into_owned())),
        ];
        let expected = [&families.user_agent, &families.os, &families.device];
        for ((field, found), expected) in found.into_iter().zip(expected) {
            let Some(expected) = expected else { continue };
            if found.as_ref() == Some(expected) {
                shown.insert((field, expected.as_str()));
            } else {
                problems.push(Problem::new(
                    sample.location.clone(),
                    format!("ua-parser gives the {field} family {found:?}, not {expected:?}"),
                ));
            }
        }
    }
    for rule in &catalog.rules {
        if let Rule::UaMap(row) = &rule.value {
            let field = match row.field {
                UaField::Os => "os",
                UaField::Device => "device",
            };
            if !shown.contains(&(field, row.family.as_str())) {
                problems.push(Problem::new(
                    rule.location.clone(),
                    format!(
                        "no user agent of ua_samples.jsonl shows ua-parser giving the {field} family {:?}",
                        row.family
                    ),
                ));
            } else if let Some(row_major) = &row.os_major
                && !shown_versions.iter().any(|(os, major, minor)| {
                    *os == row.family
                        && major.as_deref() == Some(row_major.as_str())
                        && row
                            .os_minor
                            .as_ref()
                            // ua-parser never gives an empty `minor`.
                            .is_none_or(|row_minor| minor.as_deref().unwrap_or("") == row_minor)
                })
            {
                let minor = match row.os_minor.as_deref() {
                    None => String::new(),
                    Some("") => " and no minor".to_owned(),
                    Some(minor) => format!(" and minor {minor:?}"),
                };
                problems.push(Problem::new(
                    rule.location.clone(),
                    format!(
                        "no user agent of ua_samples.jsonl shows ua-parser giving the os family {:?} with major {row_major:?}{minor}",
                        row.family
                    ),
                ));
            }
        }
    }
    for row in &catalog.products {
        if row.value.source == SOURCE && !shown.contains(&("user_agent", row.value.name.as_str())) {
            problems.push(Problem::new(
                row.location.clone(),
                format!(
                    "no user agent of ua_samples.jsonl shows ua-parser giving the user_agent family {:?}",
                    row.value.name
                ),
            ));
        }
    }
    Problems::check(problems)
}
