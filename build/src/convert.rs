//! Turning the pinned public sources into what the pack takes from them.
//!
//! Each source the build knows has a converter: `ieee-ra` and
//! `endoflife-date` read their committed copies, and `recog` and `uap-core`
//! read files of their pinned commits, which [`fetch_inputs`] fetches. A source the build has no
//! converter for gives nothing but its notice.

pub mod endoflife;
pub mod ieee;
pub mod recog;
pub mod uap;

use std::{collections::BTreeMap, path::Path};

use anyhow::Result;
use serde_json::Value;

use crate::{
    catalog::{Catalog, Converted},
    fetch,
    sources::Source,
};

/// What a build takes from the sources.
#[derive(Debug, Default)]
pub struct Conversion {
    /// The rules of each source, and what each left out.
    pub converted: Vec<Converted>,
    /// The content of `ua/regexes.json`, when uap-core is a source.
    pub ua_regexes: Option<Value>,
}

impl From<Vec<Converted>> for Conversion {
    fn from(converted: Vec<Converted>) -> Self {
        Self {
            converted,
            ua_regexes: None,
        }
    }
}

/// The files fetched for each source, by source name and path.
pub type Inputs = BTreeMap<String, BTreeMap<String, Vec<u8>>>;

/// Returns the files a source's converter reads at its pinned commit, or
/// nothing for a source whose originals are not fetched.
#[must_use]
pub fn fetched_files(source: &str) -> &'static [&'static str] {
    match source {
        recog::SOURCE => &recog::FILES,
        uap::SOURCE => &uap::FILES,
        _ => &[],
    }
}

/// Returns the files of a fetched source a change to which also counts as a
/// change of the source: those with its license.
#[must_use]
pub fn license_files(source: &str) -> &'static [&'static str] {
    match source {
        recog::SOURCE => &recog::LICENSE_FILES,
        uap::SOURCE => &uap::LICENSE_FILES,
        _ => &[],
    }
}

/// Returns what the build reads of a fetched file of a source, in a form
/// in which two versions of the file read the same exactly when the build
/// takes the same from both. For most files that is the file itself; of
/// Recog's `xml/http_servers.xml` it is only the fingerprints of UPnP
/// devices.
#[must_use]
pub fn read_by_build(source: &str, path: &str, bytes: &[u8]) -> Vec<u8> {
    match source {
        recog::SOURCE => recog::read_by_build(path, bytes),
        _ => bytes.to_vec(),
    }
}

/// Fetches the files each source's converter reads, at its pinned version.
///
/// # Errors
///
/// Returns an error if a file cannot be fetched.
pub fn fetch_inputs(catalog: &Catalog, cache: &Path) -> Result<Inputs> {
    let mut inputs = Inputs::new();
    for source in &catalog.sources {
        let paths = fetched_files(&source.name);
        if !paths.is_empty() {
            inputs.insert(source.name.clone(), fetch_source(cache, source, paths)?);
        }
    }
    Ok(inputs)
}

/// Fetches files of a source at its pinned commit.
///
/// # Errors
///
/// Returns an error if a file cannot be fetched.
pub fn fetch_source(
    cache: &Path,
    source: &Source,
    paths: &[&str],
) -> Result<BTreeMap<String, Vec<u8>>> {
    fetch::files_at(cache, &source.name, &source.url, &source.version, paths)
}

/// Converts every source the build knows.
///
/// # Errors
///
/// Returns an error if a source's files are missing or not of its form, or
/// if what a table says of a source does not hold.
pub fn convert(catalog: &Catalog, inputs: &Inputs) -> Result<Conversion> {
    let mut conversion = Conversion::default();
    let empty = BTreeMap::new();
    for source in &catalog.sources {
        let files = inputs.get(&source.name).unwrap_or(&empty);
        match source.name.as_str() {
            ieee::SOURCE => conversion
                .converted
                .push(ieee::convert(source, &catalog.maps)?),
            endoflife::SOURCE => conversion
                .converted
                .push(endoflife::convert(source, &catalog.maps)?),
            recog::SOURCE => conversion.converted.push(recog::convert(catalog, files)?),
            uap::SOURCE => {
                let (converted, regexes) = uap::convert(catalog, files)?;
                conversion.converted.push(converted);
                conversion.ua_regexes = Some(regexes);
            }
            _ => {}
        }
    }
    Ok(conversion)
}
