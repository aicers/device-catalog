//! The tables that turn what a host reports of itself, its operating system
//! and its manufacturer, into the names of the pack, and their checks.
//!
//! A reader refuses a whole pack for most of what is refused here. The rest,
//! [`misreading_problems`], it would take, and give hosts a wrong name or
//! version by.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::{
    catalog::{Located, Names, at, missing_name},
    problem::{Location, Problem},
    rows::{EMPTY_ID, HostOsRow, HostVendorRow},
    vocab::{OsFamily, comparable},
};

/// The file of what hosts report of their OS, in the pack and in `tables/`
/// alike.
pub(crate) const HOST_OS: &str = "host_os.jsonl";
/// The file of the manufacturers hosts report, in the pack and in `tables/`
/// alike.
pub(crate) const HOST_VENDOR: &str = "host_vendor.jsonl";

/// The editions of a row of `host_os.jsonl`, if it has any, as they are
/// compared, and the place of the row.
type RowEditions<'a> = (Option<BTreeSet<String>>, &'a Location);

/// Checks the rows of `host_vendor.jsonl` by themselves, against each other
/// and against the vendors.
pub(crate) fn check_vendors(
    rows: &[Located<HostVendorRow>],
    names: &Names<'_>,
    problems: &mut Vec<Problem>,
) {
    let mut seen = HashMap::new();
    for Located { location, value } in rows {
        let mut messages = Vec::new();
        if value.id.trim().is_empty() {
            messages.push(EMPTY_ID.to_owned());
        }
        let text = comparable(&value.r#match);
        if text.is_empty() {
            messages.push("`match` is blank".to_owned());
        }
        if !names.vendors.contains(value.vendor.as_str()) {
            messages.push(missing_name("vendor", &value.vendor));
        }
        if let Some(first) = seen.insert(text, location) {
            messages.push(format!(
                "`match` {:?} is the same text as the one at {first}",
                value.r#match
            ));
        }
        problems.extend(at(location, messages));
    }
}

/// Checks the rows of `host_os.jsonl` by themselves, against each other and
/// against the OS names. Whether a version is one of its OS name is for the
/// build, which knows the versions the source rules add.
pub(crate) fn check_oses(
    rows: &[Located<HostOsRow>],
    names: &Names<'_>,
    problems: &mut Vec<Problem>,
) {
    let mut seen: BTreeMap<_, Vec<RowEditions<'_>>> = BTreeMap::new();
    for Located { location, value } in rows {
        let mut messages = cell_problems(value);
        match names.os_names.get(value.os_name.as_str()) {
            None => messages.push(missing_name("OS name", &value.os_name)),
            Some(family) if *family != value.os_family => messages.push(format!(
                "`os_family` is not the family of {:?}, which is {:?}",
                value.os_name,
                family.as_str()
            )),
            Some(_) => {}
        }

        let editions: Option<BTreeSet<_>> = value
            .editions
            .as_ref()
            .map(|editions| editions.iter().map(|text| comparable(text)).collect());
        let same = seen
            .entry((value.os_family, comparable(&value.name), value.build))
            .or_default();
        for (others, first) in same.iter() {
            let shared = match (others, &editions) {
                (None, None) => "neither has `editions`".to_owned(),
                (Some(others), Some(editions)) => match others.intersection(editions).next() {
                    Some(edition) => format!("both have the edition {edition:?}"),
                    None => continue,
                },
                _ => continue,
            };
            messages.push(format!(
                "the row at {first} has the same `os_family`, `name` and `build`, and {shared}"
            ));
        }
        same.push((editions, location));

        messages.extend(misreading_problems(value, rows, names));
        problems.extend(at(location, messages));
    }
}

/// Returns what is wrong with the cells of a `host_os.jsonl` row taken by
/// itself, for which a reader refuses the pack.
fn cell_problems(row: &HostOsRow) -> Vec<String> {
    let mut problems = Vec::new();
    if row.id.trim().is_empty() {
        problems.push(EMPTY_ID.to_owned());
    }
    let others: &[_] = match row.os_family {
        OsFamily::Windows => &[("version_parts", row.version_parts.is_some())],
        OsFamily::Linux => &[
            ("build", row.build.is_some()),
            ("editions", row.editions.is_some()),
            ("os_version", row.os_version.is_some()),
        ],
        other => {
            problems.push(format!(
                "`os_family` is {:?}, not \"windows\" or \"linux\"",
                other.as_str()
            ));
            &[]
        }
    };
    for (cell, _) in others.iter().filter(|(_, is_there)| *is_there) {
        problems.push(format!(
            "`{cell}` is not for a row whose `os_family` is {:?}",
            row.os_family.as_str()
        ));
    }
    if comparable(&row.name).is_empty() {
        problems.push("`name` is blank".to_owned());
    }
    if let Some(editions) = &row.editions {
        if editions.is_empty() {
            problems.push("`editions` is empty".to_owned());
        }
        if editions.iter().any(|text| comparable(text).is_empty()) {
            problems.push("`editions` has a blank text".to_owned());
        }
    }
    if row.version_parts == Some(0) {
        problems.push("`version_parts` is 0".to_owned());
    }
    problems
}

/// Returns why a reader, which takes the row, would give hosts a wrong name
/// or version by it.
///
/// A row with `editions` goes before every other, so without a `build` it
/// would give hosts of every build its version. And a Windows name is matched
/// by its start, so the row of `Windows Server 2012` also matches a host of
/// `Windows Server 2012 R2`, unless their builds tell them apart.
fn misreading_problems(
    row: &HostOsRow,
    rows: &[Located<HostOsRow>],
    names: &Names<'_>,
) -> Vec<String> {
    let mut problems = Vec::new();
    if row.os_family != OsFamily::Windows {
        return problems;
    }
    if row.editions.is_some() && row.build.is_none() {
        problems.push(
            "`editions` needs a `build`: the row would go first for hosts of every build"
                .to_owned(),
        );
    }

    let name = comparable(&row.name);
    let os_name = comparable(&row.os_name);
    // A blank name is refused for that alone.
    if name.is_empty() {
        return problems;
    }
    for (longer, _) in names
        .os_names
        .iter()
        .filter(|(_, family)| **family == OsFamily::Windows)
    {
        let text = comparable(longer);
        if text == name || text == os_name || !text.starts_with(&name) {
            continue;
        }
        let Some(build) = row.build else {
            problems.push(format!(
                "`name` {:?} also starts the OS name {longer:?}, so the row needs a `build`",
                row.name
            ));
            continue;
        };
        let of_longer = || {
            rows.iter().filter(|other| {
                other.value.os_family == OsFamily::Windows && comparable(&other.value.name) == text
            })
        };
        if !of_longer()
            .any(|other| other.value.build.is_some() && comparable(&other.value.os_name) == text)
        {
            problems.push(format!(
                "`name` {:?} also starts the OS name {longer:?}, which has no row of its own with a `build`",
                row.name
            ));
        }
        if let Some(other) = of_longer().find(|other| other.value.build == Some(build)) {
            problems.push(format!(
                "`name` {:?} also starts the OS name {longer:?}, whose row at {} has the same `build` {build}",
                row.name, other.location
            ));
        }
    }
    problems
}
