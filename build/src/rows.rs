//! The rows of the tables and of the pack, one type per file.
//!
//! A row type holds exactly the cells `docs/FORMAT.md` gives its file. A
//! hand-written row also carries `evidence`, which is read and never
//! written, so it cannot reach a pack.

use std::fmt;

use regex::Regex;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, Error},
};
use serde_json::Value;

use crate::vocab::{
    DeviceType, Grade, OsFamily, PrefixBits, Proto, Role, Ttl, UaField, is_https_url, is_iso_date,
    is_service_name,
};

/// What a service name that does not have its form is refused for.
const SERVICE_FORM: &str = "a service name is `_<name>._tcp` or `_<name>._udp` in lowercase, without `.local` or a trailing dot";

/// What a row whose `id` is blank is refused for.
pub(crate) const EMPTY_ID: &str = "`id` is empty";

/// Reads an optional cell that is there. `null` is not a way to leave a
/// cell out.
pub(crate) fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Parses JSON that has the form `docs/FORMAT.md` gives it.
///
/// Reading into the type is not enough: serde also takes an object written
/// as a list of its cells, and a word written as `{"word": null}`.
pub(crate) fn parse_exact<T>(json: &[u8]) -> serde_json::Result<T>
where
    T: DeserializeOwned + Serialize,
{
    let parsed = serde_json::from_slice(json)?;
    check_form(&parsed, &serde_json::from_slice(json)?)?;
    Ok(parsed)
}

/// Refuses `given` if writing `parsed`, which was read from it, gives
/// anything else.
fn check_form(parsed: &impl Serialize, given: &Value) -> serde_json::Result<()> {
    let expected = serde_json::to_value(parsed)?;
    if expected == *given {
        return Ok(());
    }
    let cell = given.as_object().and_then(|cells| {
        cells
            .iter()
            .find(|(name, value)| expected.get(name) != Some(value))
    });
    Err(Error::custom(match cell {
        Some((name, _)) => format!("`{name}` does not have the JSON form of the format"),
        None => "not a JSON object of the format".to_owned(),
    }))
}

/// Refuses `row` if writing `parsed` and its `evidence`, which were read
/// from it, gives anything else.
fn check_hand_written_form(
    parsed: &impl Serialize,
    evidence: &[Evidence],
    row: &[u8],
) -> serde_json::Result<()> {
    let mut cells: Value = serde_json::from_slice(row)?;
    // Never written with the row, so compared by itself.
    let given = cells
        .as_object_mut()
        .and_then(|cells| cells.remove("evidence"));
    check_form(parsed, &cells)?;
    if let Some(given) = given
        && serde_json::to_value(evidence)? != given
    {
        return Err(Error::custom(
            "`evidence` does not have the JSON form of the format",
        ));
    }
    Ok(())
}

/// A file of the pack whose rows are rules with an `id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleFile {
    Oui,
    Dhcp,
    DhcpVendorClass,
    Mdns,
    Syn,
    Ssh,
    Ssdp,
    UaMap,
    Roles,
}

impl RuleFile {
    /// Every rule file.
    pub const ALL: [Self; 9] = [
        Self::Oui,
        Self::Dhcp,
        Self::DhcpVendorClass,
        Self::Mdns,
        Self::Syn,
        Self::Ssh,
        Self::Ssdp,
        Self::UaMap,
        Self::Roles,
    ];

    /// Returns the file's name, in the pack and in `tables/` alike.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Oui => "oui.jsonl",
            Self::Dhcp => "dhcp.jsonl",
            Self::DhcpVendorClass => "dhcp_vendor_class.jsonl",
            Self::Mdns => "mdns.jsonl",
            Self::Syn => "syn.jsonl",
            Self::Ssh => "ssh.jsonl",
            Self::Ssdp => "ssdp.jsonl",
            Self::UaMap => "ua_map.jsonl",
            Self::Roles => "roles.jsonl",
        }
    }
}

/// Why a hand-written rule says what it says.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Evidence {
    /// A capture: the day it was taken, and the device with its system.
    Capture { date: String, device: String },
    /// A rule of a public source.
    SourceRule { source: String, rule: String },
    /// A public specification, registry or manufacturer's document, by its
    /// address.
    Document { url: String },
}

/// What a classification rule says of a device.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub device_type: Option<DeviceType>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_family: Option<OsFamily>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_name: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_version: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub vendor: Option<String>,
}

impl Outcome {
    /// Returns whether no cell is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// A row of `oui.jsonl`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OuiRule {
    pub id: String,
    pub prefix: String,
    pub bits: PrefixBits,
    pub vendor: String,
    pub grade: Grade,
}

/// A row of `dhcp.jsonl`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpRule {
    pub id: String,
    pub param_req_list: Vec<u8>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub class_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_id_type: Option<u8>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_arch: Option<Vec<u16>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub ip_ttl: Option<Ttl>,
    pub result: Outcome,
    pub grade: Grade,
    #[serde(default, skip_serializing)]
    pub evidence: Vec<Evidence>,
}

/// A row of `dhcp_vendor_class.jsonl`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpVendorClassRule {
    pub id: String,
    pub pattern: String,
    pub result: Outcome,
    pub grade: Grade,
}

/// A row of `mdns.jsonl`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MdnsRule {
    pub id: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub service: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub txt_key: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pattern: Option<String>,
    pub result: Outcome,
    pub grade: Grade,
    #[serde(default, skip_serializing)]
    pub evidence: Vec<Evidence>,
}

/// A row of `syn.jsonl`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SynRule {
    pub id: String,
    pub ttl: Ttl,
    pub df: bool,
    pub window: u16,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub window_scale: Option<u8>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mss: Option<u16>,
    pub options: Vec<u8>,
    pub result: Outcome,
    pub grade: Grade,
    #[serde(default, skip_serializing)]
    pub evidence: Vec<Evidence>,
}

/// A row of `ssh.jsonl`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SshRule {
    pub id: String,
    pub pattern: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub result: Option<Outcome>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub product: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub version_group: Option<usize>,
    pub grade: Grade,
}

/// A row of `ssdp.jsonl`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SsdpRule {
    pub id: String,
    pub pattern: String,
    pub result: Outcome,
    pub grade: Grade,
    #[serde(default, skip_serializing)]
    pub evidence: Vec<Evidence>,
}

/// A row of `ua_map.jsonl`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UaMapRule {
    pub id: String,
    pub field: UaField,
    pub family: String,
    /// The `major` ua-parser must give the OS.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_major: Option<String>,
    /// The `minor` ua-parser must give the OS. Empty when it must give
    /// none.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_minor: Option<String>,
    pub result: Outcome,
    pub grade: Grade,
    #[serde(default, skip_serializing)]
    pub evidence: Vec<Evidence>,
}

/// A service a device offers.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub port: u16,
    pub proto: Proto,
}

/// A row of `roles.jsonl`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoleRule {
    pub id: String,
    pub role: Role,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub all_services: Option<Vec<Service>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub any_service: Option<Vec<Service>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub any_mdns_service: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub dhcp_server: Option<bool>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub dhcp_vendor_class: Option<String>,
    pub grade: Grade,
    #[serde(default, skip_serializing)]
    pub evidence: Vec<Evidence>,
}

/// A row of `eol.jsonl`: the day standard security support of an OS, or of
/// one version of it, ends.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EolRow {
    pub id: String,
    pub os_name: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_version: Option<String>,
    pub eol: String,
    #[serde(default, skip_serializing)]
    pub evidence: Vec<Evidence>,
}

impl EolRow {
    /// Parses one row.
    ///
    /// # Errors
    ///
    /// Returns an error if the row is not a JSON object with the cells and
    /// values the file takes.
    pub fn parse(row: &[u8]) -> serde_json::Result<Self> {
        let parsed: Self = serde_json::from_slice(row)?;
        check_hand_written_form(&parsed, &parsed.evidence, row)?;
        Ok(parsed)
    }

    /// Returns what is wrong with the row taken by itself, beyond what
    /// parsing already refused.
    pub(crate) fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.id.trim().is_empty() {
            problems.push(EMPTY_ID.to_owned());
        }
        if !is_iso_date(&self.eol) {
            problems.push(format!("`eol` {:?} is not a date (YYYY-MM-DD)", self.eol));
        }
        problems
    }
}

/// A row of `host_vendor.jsonl`: the vendor a manufacturer text of SMBIOS
/// stands for.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostVendorRow {
    pub id: String,
    /// The whole text a host reports.
    pub r#match: String,
    pub vendor: String,
    #[serde(default, skip_serializing)]
    pub evidence: Vec<Evidence>,
}

impl HostVendorRow {
    /// Parses one row.
    ///
    /// # Errors
    ///
    /// Returns an error if the row is not a JSON object with the cells and
    /// values the file takes.
    pub fn parse(row: &[u8]) -> serde_json::Result<Self> {
        let parsed: Self = serde_json::from_slice(row)?;
        check_hand_written_form(&parsed, &parsed.evidence, row)?;
        Ok(parsed)
    }
}

/// A row of `host_os.jsonl`: the OS name and version what a host reports of
/// its operating system stands for.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostOsRow {
    pub id: String,
    /// The family of the hosts the row is for: Windows or Linux.
    pub os_family: OsFamily,
    /// What the product name of a Windows host starts with, or the whole
    /// `NAME` of a Linux host.
    pub name: String,
    /// The number before the first dot of the build. Only for Windows.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub build: Option<u32>,
    /// The `EditionID`s of which the host has one. Only for Windows.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub editions: Option<Vec<String>>,
    /// How many of the parts of `VERSION_ID` make the version. Only for
    /// Linux.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub version_parts: Option<u32>,
    pub os_name: String,
    /// Only for Windows.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing)]
    pub evidence: Vec<Evidence>,
}

impl HostOsRow {
    /// Parses one row.
    ///
    /// # Errors
    ///
    /// Returns an error if the row is not a JSON object with the cells and
    /// values the file takes.
    pub fn parse(row: &[u8]) -> serde_json::Result<Self> {
        let parsed: Self = serde_json::from_slice(row)?;
        check_hand_written_form(&parsed, &parsed.evidence, row)?;
        Ok(parsed)
    }
}

/// A rule of any file.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum Rule {
    Oui(OuiRule),
    Dhcp(DhcpRule),
    DhcpVendorClass(DhcpVendorClassRule),
    Mdns(MdnsRule),
    Syn(SynRule),
    Ssh(SshRule),
    Ssdp(SsdpRule),
    UaMap(UaMapRule),
    Roles(RoleRule),
}

impl Rule {
    /// Parses one row of `file`.
    ///
    /// # Errors
    ///
    /// Returns an error if the row is not a JSON object with the cells and
    /// values the file takes.
    pub fn parse(file: RuleFile, row: &[u8]) -> serde_json::Result<Self> {
        let rule = match file {
            RuleFile::Oui => Self::Oui(serde_json::from_slice(row)?),
            RuleFile::Dhcp => Self::Dhcp(serde_json::from_slice(row)?),
            RuleFile::DhcpVendorClass => Self::DhcpVendorClass(serde_json::from_slice(row)?),
            RuleFile::Mdns => Self::Mdns(serde_json::from_slice(row)?),
            RuleFile::Syn => Self::Syn(serde_json::from_slice(row)?),
            RuleFile::Ssh => Self::Ssh(serde_json::from_slice(row)?),
            RuleFile::Ssdp => Self::Ssdp(serde_json::from_slice(row)?),
            RuleFile::UaMap => Self::UaMap(serde_json::from_slice(row)?),
            RuleFile::Roles => Self::Roles(serde_json::from_slice(row)?),
        };
        check_hand_written_form(&rule, rule.evidence(), row)?;
        Ok(rule)
    }

    /// Returns the file the rule belongs to.
    #[must_use]
    pub fn file(&self) -> RuleFile {
        match self {
            Self::Oui(_) => RuleFile::Oui,
            Self::Dhcp(_) => RuleFile::Dhcp,
            Self::DhcpVendorClass(_) => RuleFile::DhcpVendorClass,
            Self::Mdns(_) => RuleFile::Mdns,
            Self::Syn(_) => RuleFile::Syn,
            Self::Ssh(_) => RuleFile::Ssh,
            Self::Ssdp(_) => RuleFile::Ssdp,
            Self::UaMap(_) => RuleFile::UaMap,
            Self::Roles(_) => RuleFile::Roles,
        }
    }

    /// Returns the rule's `id`.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Oui(rule) => &rule.id,
            Self::Dhcp(rule) => &rule.id,
            Self::DhcpVendorClass(rule) => &rule.id,
            Self::Mdns(rule) => &rule.id,
            Self::Syn(rule) => &rule.id,
            Self::Ssh(rule) => &rule.id,
            Self::Ssdp(rule) => &rule.id,
            Self::UaMap(rule) => &rule.id,
            Self::Roles(rule) => &rule.id,
        }
    }

    /// Returns the evidence of a hand-written rule.
    pub(crate) fn evidence(&self) -> &[Evidence] {
        match self {
            Self::Oui(_) | Self::DhcpVendorClass(_) | Self::Ssh(_) => &[],
            Self::Dhcp(rule) => &rule.evidence,
            Self::Mdns(rule) => &rule.evidence,
            Self::Syn(rule) => &rule.evidence,
            Self::Ssdp(rule) => &rule.evidence,
            Self::UaMap(rule) => &rule.evidence,
            Self::Roles(rule) => &rule.evidence,
        }
    }

    /// Returns the `result` cell, where the row has one.
    pub(crate) fn result(&self) -> Option<&Outcome> {
        match self {
            Self::Oui(_) | Self::Roles(_) => None,
            Self::Dhcp(rule) => Some(&rule.result),
            Self::DhcpVendorClass(rule) => Some(&rule.result),
            Self::Mdns(rule) => Some(&rule.result),
            Self::Syn(rule) => Some(&rule.result),
            Self::Ssh(rule) => rule.result.as_ref(),
            Self::Ssdp(rule) => Some(&rule.result),
            Self::UaMap(rule) => Some(&rule.result),
        }
    }

    /// Returns the vendor the rule names, in either place one can be.
    pub(crate) fn vendor(&self) -> Option<&str> {
        match self {
            Self::Oui(rule) => Some(&rule.vendor),
            _ => self.result()?.vendor.as_deref(),
        }
    }

    /// Returns the product the rule names.
    pub(crate) fn product(&self) -> Option<&str> {
        match self {
            Self::Ssh(rule) => rule.product.as_deref(),
            _ => None,
        }
    }

    /// Returns the rule's regular expression and the cell it is in.
    pub(crate) fn pattern(&self) -> Option<(&'static str, &str)> {
        match self {
            Self::Oui(_) | Self::Syn(_) | Self::UaMap(_) => None,
            Self::Dhcp(rule) => Some(("class_id", rule.class_id.as_deref()?)),
            Self::DhcpVendorClass(rule) => Some(("pattern", &rule.pattern)),
            Self::Mdns(rule) => Some(("pattern", rule.pattern.as_deref()?)),
            Self::Ssh(rule) => Some(("pattern", &rule.pattern)),
            Self::Ssdp(rule) => Some(("pattern", &rule.pattern)),
            Self::Roles(rule) => Some(("dhcp_vendor_class", rule.dhcp_vendor_class.as_deref()?)),
        }
    }

    /// Compiles the rule's regular expression the way REview does.
    pub(crate) fn compile(&self) -> Result<Option<Regex>, PatternError> {
        self.pattern()
            .map(|(cell, pattern)| compile_pattern(cell, pattern))
            .transpose()
    }

    /// Returns what is wrong with the row taken by itself, beyond what
    /// parsing already refused. The regular expression is not looked at.
    pub(crate) fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let mut require = |holds: bool, message: &str| {
            if !holds {
                problems.push(message.to_owned());
            }
        };

        require(!self.id().trim().is_empty(), EMPTY_ID);
        if let Some((cell, pattern)) = self.pattern() {
            require(!pattern.is_empty(), &format!("`{cell}` is empty"));
        }
        match self {
            Self::Oui(rule) => require(
                rule.prefix.len() == rule.bits.digits()
                    && rule
                        .prefix
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
                "`prefix` must be `bits`/4 lowercase hexadecimal digits",
            ),
            Self::Dhcp(rule) => {
                // Neither DHCP option can be empty on the wire.
                require(!rule.param_req_list.is_empty(), "`param_req_list` is empty");
                require(
                    rule.client_arch
                        .as_ref()
                        .is_none_or(|list| !list.is_empty()),
                    "`client_arch` is empty",
                );
            }
            Self::Mdns(rule) => {
                require(
                    rule.service.is_some() || rule.txt_key.is_some(),
                    "one of `service` and `txt_key` is required",
                );
                if let Some(name) = &rule.service {
                    require(
                        is_service_name(name),
                        &format!("`service` is {name:?}: {SERVICE_FORM}"),
                    );
                }
                require(
                    rule.txt_key.as_ref().is_none_or(|key| !key.is_empty()),
                    "`txt_key` is empty",
                );
                require(
                    rule.txt_key.is_some() == rule.pattern.is_some(),
                    "`txt_key` and `pattern` go together: the pattern is matched against that key's value",
                );
            }
            Self::Ssh(rule) => {
                require(
                    rule.result.is_some() || rule.product.is_some(),
                    "one of `result` and `product` is required",
                );
                require(
                    rule.version_group.is_none() || rule.product.is_some(),
                    "`version_group` is only for a rule with a `product`",
                );
            }
            Self::UaMap(rule) => {
                require(!rule.family.is_empty(), "`family` is empty");
                require(
                    rule.field == UaField::Os
                        || (rule.os_major.is_none() && rule.os_minor.is_none()),
                    "`os_major` and `os_minor` are only for a rule whose `field` is `os`",
                );
                require(rule.os_major.as_deref() != Some(""), "`os_major` is empty");
                require(
                    rule.os_minor.is_none() || rule.os_major.is_some(),
                    "`os_minor` needs an `os_major`",
                );
            }
            Self::Roles(rule) => {
                require(
                    rule.all_services.is_some()
                        || rule.any_service.is_some()
                        || rule.any_mdns_service.is_some()
                        || rule.dhcp_server.is_some()
                        || rule.dhcp_vendor_class.is_some(),
                    "a role rule needs at least one condition",
                );
                for (cell, services) in [
                    ("all_services", &rule.all_services),
                    ("any_service", &rule.any_service),
                ] {
                    let Some(services) = services else { continue };
                    require(!services.is_empty(), &format!("`{cell}` is empty"));
                    require(
                        services.iter().all(|service| service.port != 0),
                        &format!("`{cell}` has port 0"),
                    );
                }
                if let Some(names) = &rule.any_mdns_service {
                    require(!names.is_empty(), "`any_mdns_service` is empty");
                    for name in names {
                        require(
                            is_service_name(name),
                            &format!("`any_mdns_service` has {name:?}: {SERVICE_FORM}"),
                        );
                    }
                }
            }
            Self::DhcpVendorClass(_) | Self::Syn(_) | Self::Ssdp(_) => {}
        }
        if let Some(result) = self.result() {
            require(
                !result.is_empty() || self.product().is_some(),
                "the rule produces nothing: `result` has no cell",
            );
        }
        problems
    }
}

/// Returns what is wrong with the evidence of a hand-written row, given
/// whether a source of some name is in `sources/`.
pub(crate) fn evidence_problems(
    evidence: &[Evidence],
    is_source: impl Fn(&str) -> bool,
) -> Vec<String> {
    if evidence.is_empty() {
        return vec!["a hand-written row needs `evidence`".to_owned()];
    }
    let mut problems = Vec::new();
    for evidence in evidence {
        match evidence {
            Evidence::Capture { date, device } => {
                if !is_iso_date(date) {
                    problems.push(format!("capture date {date:?} is not a date (YYYY-MM-DD)"));
                }
                if device.trim().is_empty() {
                    problems.push("the capture names no device".to_owned());
                }
            }
            Evidence::SourceRule { source, rule } => {
                if !is_source(source) {
                    problems.push(format!("evidence source {source:?} is not in sources/"));
                }
                if rule.trim().is_empty() {
                    problems.push("the evidence names no source rule".to_owned());
                }
            }
            Evidence::Document { url } => {
                if !is_https_url(url) {
                    problems.push(format!(
                        "evidence document {url:?} is not an https address without whitespace"
                    ));
                }
            }
        }
    }
    problems
}

/// Compiles a regular expression the way REview does, naming the cell it
/// is in when it does not compile.
pub(crate) fn compile_pattern(cell: &'static str, pattern: &str) -> Result<Regex, PatternError> {
    Regex::new(pattern).map_err(|error| PatternError { cell, error })
}

/// A regular expression the `regex` crate refused.
#[derive(Debug)]
pub(crate) struct PatternError {
    cell: &'static str,
    error: regex::Error,
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The crate draws the pattern above its message; the message is the
        // last line.
        let text = self.error.to_string();
        let message = text.lines().last().unwrap_or_default().trim();
        let message = message.strip_prefix("error: ").unwrap_or(message);
        write!(f, "`{}` does not compile: {message}", self.cell)
    }
}

/// What a `normalize.jsonl` row defines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NormalizeKind {
    OsFamily,
    OsName,
    OsVersion,
    Vendor,
    Product,
}

/// A row of `normalize.jsonl`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NormalizeRow {
    pub kind: NormalizeKind,
    pub value: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub family: Option<OsFamily>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_name: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub display: Option<String>,
}

/// A row of `products.jsonl`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProductRow {
    pub source: String,
    pub name: String,
    pub product: String,
}
