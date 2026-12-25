//! endoflife.date: its releases of the operating systems taken, as its API
//! gives them, the copies committed under `sources/endoflife-date/files/`,
//! and the end of support dates made of them.

use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    catalog::{Converted, Dropped, ReleaseVersion, SourceEol, Unmapped, lines},
    maps::{EOL_MAP, EolMapRow, Maps, compile_release},
    pack::to_jsonl,
    rows::{parse_exact, present},
    sources::Source,
    vocab::is_iso_date,
};

/// The name of the source in `sources/`.
pub const SOURCE: &str = "endoflife-date";
/// The products taken, by the name endoflife.date gives each.
/// `build/scripts/fetch-latest.sh` fetches the same.
pub const PRODUCTS: [&str; 12] = [
    "almalinux",
    "amazon-linux",
    "debian",
    "freebsd",
    "macos",
    "oracle-linux",
    "rhel",
    "rocky-linux",
    "sles",
    "ubuntu",
    "windows",
    "windows-server",
];

/// Returns the name of a product's committed copy in `files/`.
#[must_use]
pub fn copy_file(product: &str) -> String {
    format!("{product}.jsonl")
}

/// Returns the name of a product's file as `fetch-latest.sh` downloads it.
#[must_use]
pub fn download_file(product: &str) -> String {
    format!("{product}.json")
}

/// What the build takes of a release, which is a row of a copy.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Release {
    /// The name endoflife.date gives the release.
    pub(crate) release: String,
    /// The day its security support ends. Not there when the source gives
    /// no day.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) eol: Option<String>,
}

/// The parts read of what the API gives for a product.
#[derive(Deserialize)]
struct Download {
    result: DownloadProduct,
}

#[derive(Deserialize)]
struct DownloadProduct {
    name: String,
    releases: Vec<DownloadRelease>,
}

#[derive(Deserialize)]
struct DownloadRelease {
    name: String,
    // Read this way, the cell may be null but must be there.
    #[serde(rename = "eolFrom", deserialize_with = "Option::deserialize")]
    eol_from: Option<String>,
}

/// Reads what the API gives for a product, and returns its releases in name
/// order.
///
/// # Errors
///
/// Returns an error if it is not JSON of the API's form or is of another
/// product, or if a release is there twice, has no plain name or has an end
/// of support that is not a date.
pub(crate) fn parse_download(product: &str, bytes: &[u8]) -> Result<Vec<Release>> {
    let download: Download =
        serde_json::from_slice(bytes).context("it does not have the form of the API")?;
    let DownloadProduct { name, releases } = download.result;
    ensure!(name == product, "it is of {name:?}, not {product:?}");
    let mut releases: Vec<_> = releases
        .into_iter()
        .map(|release| Release {
            release: release.name,
            eol: release.eol_from,
        })
        .collect();
    releases.sort_unstable();
    check(&releases)?;
    Ok(releases)
}

/// Reads a committed copy, which must be in the order and form
/// [`write_copy`] gives it.
///
/// # Errors
///
/// Returns an error if the copy is not in that form.
pub(crate) fn parse_copy(bytes: &[u8]) -> Result<Vec<Release>> {
    let releases = lines(bytes)
        .enumerate()
        .map(|(index, line)| parse_exact(line).with_context(|| format!("line {}", index + 1)))
        .collect::<Result<Vec<Release>>>()?;
    check(&releases)?;
    ensure!(
        write_copy(&releases)? == bytes,
        "the copy is not written in the form the build writes it"
    );
    Ok(releases)
}

/// Writes the copy of a product: its releases, one to a line, in the order
/// given.
pub(crate) fn write_copy(releases: &[Release]) -> Result<Vec<u8>> {
    to_jsonl(releases.iter())
}

/// Checks that there are releases, in name order and each once, with plain
/// names and calendar dates.
fn check(releases: &[Release]) -> Result<()> {
    ensure!(!releases.is_empty(), "it has no releases");
    for Release { release, eol } in releases {
        ensure!(
            !release.is_empty() && !release.contains(|c: char| c.is_whitespace() || c.is_control()),
            "the release name {release:?} is empty or has whitespace"
        );
        if let Some(eol) = eol {
            ensure!(
                is_iso_date(eol),
                "the end of support of {release:?} is {eol:?}, not a date (YYYY-MM-DD)"
            );
        }
    }
    let mut names = releases.iter().map(|release| &release.release);
    let mut before = names.next();
    for name in names {
        ensure!(
            before < Some(name),
            "the releases are not in name order, each once, at {name:?}"
        );
        before = Some(name);
    }
    Ok(())
}

/// Reads the committed copies into the end of support date of each release
/// that `eol_map.jsonl` maps to an OS name.
///
/// The first row that matches a release says what it is. A release no row
/// matches is dropped, and one a row says is not taken is passed over.
///
/// # Errors
///
/// Returns an error if a copy is missing or not in the form the build
/// writes, or if there is one of another product.
pub fn convert(source: &Source, maps: &Maps) -> Result<Converted> {
    let known: BTreeSet<_> = PRODUCTS.into_iter().map(copy_file).collect();
    for file in source.copies.keys() {
        ensure!(
            known.contains(file),
            "sources/{SOURCE}/files/{file} is not of a product the build takes"
        );
    }
    let mut eol = Vec::new();
    let mut dropped = Vec::new();
    for product in PRODUCTS {
        let file = copy_file(product);
        let bytes = source
            .copies
            .get(&file)
            .with_context(|| format!("sources/{SOURCE}/files/{file} is not listed"))?;
        let releases =
            parse_copy(bytes).with_context(|| format!("reading sources/{SOURCE}/files/{file}"))?;
        let rows = maps
            .eol_rows(SOURCE, product)
            .map(|row| Ok((row, compile_release(&row.release)?)))
            .collect::<Result<Vec<(&EolMapRow, _)>>>()?;
        for Release { release, eol: date } in releases {
            let name = format!("{product} {release}");
            let found = rows
                .iter()
                .find_map(|(row, regex)| Some((row, regex.captures(&release)?)));
            let mut unmapped = |reason: String| {
                dropped.push(Dropped {
                    source: SOURCE.to_owned(),
                    rule: name.clone(),
                    field: None,
                    reason,
                    unmapped: vec![Unmapped {
                        table: EOL_MAP,
                        name: name.clone(),
                    }],
                });
            };
            let Some((row, captures)) = found else {
                unmapped(format!("{EOL_MAP} does not map it"));
                continue;
            };
            let Some(os_name) = &row.os_name else {
                continue;
            };
            let version = match (captures.len(), captures.get(1)) {
                (1, _) => None,
                (_, Some(version)) => Some(ReleaseVersion {
                    text: format!(
                        "{}{}",
                        version.as_str(),
                        row.version_suffix.as_deref().unwrap_or_default()
                    ),
                    minors: row.minor_versions == Some(true),
                }),
                (_, None) => {
                    unmapped(format!(
                        "the row of {EOL_MAP} for it finds no version in it"
                    ));
                    continue;
                }
            };
            eol.push(SourceEol {
                name,
                os_name: os_name.clone(),
                version,
                eol: date,
            });
        }
    }
    Ok(Converted {
        source: SOURCE.to_owned(),
        rules: Vec::new(),
        eol,
        dropped,
        samples: Vec::new(),
    })
}
