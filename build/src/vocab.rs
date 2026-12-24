//! The fixed values the pack format uses.

use jiff::civil::Date;
use serde::{Deserialize, Serialize};

/// The kind of a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceType {
    Workstation,
    Server,
    Mobile,
    Printer,
    Network,
    Iot,
    Media,
    Voip,
}

/// The family of an operating system.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OsFamily {
    Windows,
    Macos,
    Ios,
    Android,
    Linux,
    Bsd,
    Chromeos,
    Embedded,
}

impl OsFamily {
    /// Every family, in the order `docs/FORMAT.md` lists them.
    pub const ALL: [Self; 8] = [
        Self::Windows,
        Self::Macos,
        Self::Ios,
        Self::Android,
        Self::Linux,
        Self::Bsd,
        Self::Chromeos,
        Self::Embedded,
    ];

    /// Returns the family as the pack writes it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Macos => "macos",
            Self::Ios => "ios",
            Self::Android => "android",
            Self::Linux => "linux",
            Self::Bsd => "bsd",
            Self::Chromeos => "chromeos",
            Self::Embedded => "embedded",
        }
    }
}

/// What a device does on its network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    DomainController,
    DnsServer,
    DhcpServer,
    Printer,
    IotCandidate,
}

/// How far a rule's result can be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Grade {
    High,
    Medium,
    Low,
}

impl Grade {
    /// Returns the grade as the format writes it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// A transport protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

/// What a `ua_map.jsonl` rule reads of a parsed user agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UaField {
    Os,
    Device,
}

/// An initial TTL: 64, 128 or 255.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Ttl(u8);

impl TryFrom<u8> for Ttl {
    type Error = &'static str;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            64 | 128 | 255 => Ok(Self(value)),
            _ => Err("a TTL must be 64, 128 or 255"),
        }
    }
}

impl From<Ttl> for u8 {
    fn from(ttl: Ttl) -> Self {
        ttl.0
    }
}

/// The length of a MAC prefix in bits: 24, 28 or 36.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct PrefixBits(u8);

impl PrefixBits {
    /// Returns how many hexadecimal digits the prefix has.
    #[must_use]
    pub fn digits(self) -> usize {
        usize::from(self.0 / 4)
    }
}

impl TryFrom<u8> for PrefixBits {
    type Error = &'static str;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            24 | 28 | 36 => Ok(Self(value)),
            _ => Err("bits must be 24, 28 or 36"),
        }
    }
}

impl From<PrefixBits> for u8 {
    fn from(bits: PrefixBits) -> Self {
        bits.0
    }
}

/// Returns `text` in the form REview compares what a host reports in:
/// lowercase, and without whitespace around it.
#[must_use]
pub(crate) fn comparable(text: &str) -> String {
    text.trim().to_lowercase()
}

/// Returns whether `text` is a calendar date written `YYYY-MM-DD`.
#[must_use]
pub(crate) fn is_iso_date(text: &str) -> bool {
    // The parser also takes other spellings of a date, and years before 0,
    // which are written with a sign and six digits.
    text.len() == "YYYY-MM-DD".len()
        && text
            .parse::<Date>()
            .is_ok_and(|date| date.to_string() == text)
}

/// Returns whether `text` has the form `vendor:product`.
#[must_use]
pub(crate) fn is_product(text: &str) -> bool {
    text.split_once(':').is_some_and(|(vendor, product)| {
        [vendor, product]
            .iter()
            .all(|half| !half.is_empty() && half.trim() == *half && !half.contains(':'))
    })
}

/// Returns whether `text` is an https address: `https://`, then at least
/// one character, and no whitespace anywhere.
#[must_use]
pub(crate) fn is_https_url(text: &str) -> bool {
    text.strip_prefix("https://")
        .is_some_and(|rest| !rest.is_empty())
        && !text.contains(char::is_whitespace)
}

/// Returns whether `text` is a DNS-SD service type as REview compares it:
/// `_<name>._tcp` or `_<name>._udp`, in lowercase, without `.local` or a
/// trailing dot. The name is lowercase letters, digits and hyphens, has at
/// least one letter, and neither starts nor ends with a hyphen nor has two
/// in a row (RFC 6335, section 5.1).
#[must_use]
pub(crate) fn is_service_name(text: &str) -> bool {
    let Some(name) = text
        .strip_suffix("._tcp")
        .or_else(|| text.strip_suffix("._udp"))
        .and_then(|rest| rest.strip_prefix('_'))
    else {
        return false;
    };
    name.bytes()
        .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        && name.bytes().any(|byte| byte.is_ascii_lowercase())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.contains("--")
}
