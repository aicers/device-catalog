//! Pack versions, and the release a version is compared with.

use std::{fmt, str::FromStr};

use anyhow::{Context, Result, bail, ensure};
use jiff::civil::Date;

/// A pack version, `YYYYMMDD.N`.
///
/// Ordered by the date as a number, then by `N` as a number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    date: u32,
    number: u16,
}

impl Version {
    /// The version of a build that has no tag. It is never released.
    pub const UNTAGGED: Self = Self { date: 0, number: 0 };

    /// Returns whether the date exists in the calendar.
    fn has_real_date(self) -> bool {
        let part = |value: u32| i8::try_from(value).ok();
        let (Ok(year), Some(month), Some(day)) = (
            i16::try_from(self.date / 10_000),
            part(self.date / 100 % 100),
            part(self.date % 100),
        ) else {
            return false;
        };
        year > 0 && Date::new(year, month, day).is_ok()
    }

    /// Parses a release tag, `vYYYYMMDD.N`.
    ///
    /// # Errors
    ///
    /// Returns an error if the tag has another form or its date is not a
    /// calendar date.
    pub fn from_tag(tag: &str) -> Result<Self> {
        let version: Self = tag
            .strip_prefix('v')
            .with_context(|| format!("tag {tag:?} is not of the form vYYYYMMDD.N"))?
            .parse()
            .with_context(|| format!("tag {tag:?} is not of the form vYYYYMMDD.N"))?;
        ensure!(
            version.has_real_date(),
            "the date of tag {tag:?} does not exist"
        );
        Ok(version)
    }

    /// Returns the release tag of this version.
    #[must_use]
    pub fn tag(self) -> String {
        format!("v{self}")
    }

    /// Returns the name of this version's pack file.
    #[must_use]
    pub fn pack_name(self) -> String {
        format!("device-catalog-{self}.tar.zst")
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:08}.{}", self.date, self.number)
    }
}

impl FromStr for Version {
    type Err = anyhow::Error;

    /// Parses the form only. `00000000.0` is a version too.
    fn from_str(text: &str) -> Result<Self> {
        let parsed = text.split_once('.').and_then(|(date, number)| {
            let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
            // A leading zero would give one version two spellings.
            let canonical = number == "0" || !number.starts_with('0');
            (date.len() == 8 && digits(date) && digits(number) && canonical).then_some(())?;
            Some(Self {
                date: date.parse().ok()?,
                number: number.parse().ok()?,
            })
        });
        match parsed {
            Some(version) => Ok(version),
            None => bail!("version {text:?} is not of the form YYYYMMDD.N, with N at most 65535"),
        }
    }
}

/// Returns the highest release in `tags`, or the highest one below
/// `before` when that is given.
///
/// `tags` are the tags of the published releases. One that is not a pack
/// version is not a pack release, so it is passed over.
#[must_use]
pub fn previous_release<'a>(
    tags: impl IntoIterator<Item = &'a str>,
    before: Option<Version>,
) -> Option<Version> {
    tags.into_iter()
        .filter_map(|tag| Version::from_tag(tag).ok())
        .filter(|version| before.is_none_or(|before| *version < before))
        .max()
}

/// Returns the version `tag` releases, given the published releases' tags.
///
/// # Errors
///
/// Returns an error if the tag is not `vYYYYMMDD.N`, if its date does not
/// exist, or if it is not newer than every release there is.
pub fn release_version<'a>(
    tag: &str,
    releases: impl IntoIterator<Item = &'a str>,
) -> Result<Version> {
    let version = Version::from_tag(tag)?;
    if let Some(latest) = previous_release(releases, None) {
        ensure!(
            version > latest,
            "version {version} is not newer than the released {latest}"
        );
    }
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_by_number_not_by_text() {
        let parse = |text: &str| text.parse::<Version>().unwrap();
        assert!(parse("20261218.9") < parse("20261218.10"));
        assert!(parse("20261218.10") < parse("20261219.1"));
        assert_eq!(parse("00000000.0"), Version::UNTAGGED);
        assert_eq!(Version::UNTAGGED.to_string(), "00000000.0");
    }

    #[test]
    fn refuses_malformed_tags_and_missing_dates() {
        for tag in [
            "20261218.1",
            "v20261218",
            "v20261218.",
            "v2026121.1",
            "v020261218.1",
            "v20261218.1.2",
            "v20261218.01",
            "v20261218.65536",
            "v20261218.+1",
            "v+0261218.1",
            "v20261218.1-rc1",
            "v20261218.1 ",
            "V20261218.1",
            "v20260229.1",
            "v20261301.1",
            "v20261200.1",
            "v00000000.0",
            "",
        ] {
            assert!(release_version(tag, []).is_err(), "{tag:?} was accepted");
        }
        assert!(release_version("v20280229.65535", []).is_ok());
    }

    #[test]
    fn a_release_must_be_newer_than_every_release() {
        let releases = ["v20261218.9", "v20261218.10", "v20261101.3"];
        for tag in ["v20261218.10", "v20261218.9", "v20261218.2", "v20261130.99"] {
            let error = release_version(tag, releases).unwrap_err().to_string();
            assert!(error.contains("20261218.10"), "{tag}: {error}");
        }
        for tag in ["v20261218.11", "v20261219.0"] {
            assert_eq!(release_version(tag, releases).unwrap().tag(), tag);
        }
    }

    #[test]
    fn picks_the_highest_release_below_a_version() {
        let tags = ["v20261218.9", "nightly", "v20261218.10", "v20261220.1"];
        let previous = |before: Option<&str>| {
            previous_release(tags, before.map(|text| text.parse().unwrap()))
                .map(|version| version.to_string())
        };
        assert_eq!(previous(None).as_deref(), Some("20261220.1"));
        assert_eq!(previous(Some("20261220.1")).as_deref(), Some("20261218.10"));
        assert_eq!(previous(Some("20261218.10")).as_deref(), Some("20261218.9"));
        assert_eq!(previous(Some("20261218.9")), None);
        assert_eq!(previous_release([], None), None);
    }
}
