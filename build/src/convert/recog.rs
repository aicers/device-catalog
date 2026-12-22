//! Rapid7 Recog: its DHCP vendor class, mDNS device-info and SSH banner
//! fingerprints, and its HTTP server fingerprints of UPnP devices, made
//! into `dhcp_vendor_class.jsonl`, `mdns.jsonl`, `ssh.jsonl` and
//! `ssdp.jsonl` rules.

use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result, bail};
use base64::{Engine, prelude::BASE64_STANDARD};
use regex::Regex;

use crate::{
    catalog::{Catalog, Converted, Dropped, Sample, SourceRule, Unmapped},
    maps::{DEVICE_TYPE_MAP, OS_MAP, OsKey, VENDOR_MAP},
    rows::{
        DhcpVendorClassRule, MdnsRule, Outcome, Rule, RuleFile, SsdpRule, SshRule, compile_pattern,
    },
    sources::sha256_hex,
    vocab::Grade,
};

/// The name of the source in `sources/`.
pub const SOURCE: &str = "recog";
/// The fingerprint files taken, and the files the license is in.
pub(crate) const FILES: [&str; 4] = [DHCP_VENDOR_CLASS, MDNS, SSH, HTTP_SERVERS];
pub(crate) const LICENSE_FILES: [&str; 2] = ["LICENSE", "COPYING"];
const DHCP_VENDOR_CLASS: &str = "xml/dhcp_vendor_class.xml";
const MDNS: &str = "xml/mdns_device-info_txt.xml";
const SSH: &str = "xml/ssh_banners.xml";
const HTTP_SERVERS: &str = "xml/http_servers.xml";
/// The text an HTTP server fingerprint's pattern has when it is of a UPnP
/// device, whose SSDP `SERVER` text is the one its HTTP server sends. Only
/// these fingerprints of `HTTP_SERVERS` are taken.
const UPNP: &str = "UPnP";
/// The TXT record keys whose fingerprints are taken.
const TXT_KEYS: [&str; 10] = [
    "md",
    "ty",
    "model",
    "mdl",
    "usb_MDL",
    "usb_MFG",
    "mfg",
    "manufacturer",
    "product",
    "am",
];
/// How many hexadecimal digits of the pattern's digest an `id` takes.
const ID_DIGITS: usize = 16;

/// A file of fingerprints, and the rules it makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    DhcpVendorClass,
    Mdns,
    Ssh,
    Ssdp,
}

impl Kind {
    fn of(path: &str) -> Option<Self> {
        match path {
            DHCP_VENDOR_CLASS => Some(Self::DhcpVendorClass),
            MDNS => Some(Self::Mdns),
            SSH => Some(Self::Ssh),
            HTTP_SERVERS => Some(Self::Ssdp),
            _ => None,
        }
    }

    fn id_prefix(self) -> &'static str {
        match self {
            Self::DhcpVendorClass => "recog-dhcp-vendor-class",
            Self::Mdns => "recog-mdns",
            Self::Ssh => "recog-ssh",
            Self::Ssdp => "recog-ssdp",
        }
    }

    /// Returns whether a fingerprint of the file is taken at all. One that
    /// is not is not a rule of the pack, and not in the dropped list either.
    fn takes(self, fingerprint: &Fingerprint) -> bool {
        self != Self::Ssdp || fingerprint.pattern.contains(UPNP)
    }
}

/// A `<param>` of a fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Param {
    /// 0 for a fixed value, or the capture group the value is in.
    pos: usize,
    name: String,
    value: Option<String>,
}

/// An `<example>` of a fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Example {
    text: String,
    /// What the fingerprint should find in it, by param name.
    expected: BTreeMap<String, String>,
}

/// One `<fingerprint>`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Fingerprint {
    pattern: String,
    flags: Vec<String>,
    params: Vec<Param>,
    examples: Vec<Example>,
}

impl Fingerprint {
    /// Returns the fixed value of a param, if it has one. A value taken
    /// from a capture group or made by filling in other params is none.
    fn fixed(&self, name: &str) -> Option<&str> {
        let param = self.params.iter().find(|param| param.name == name)?;
        let value = param.value.as_deref()?.trim();
        let interpolated = value
            .find('{')
            .and_then(|open| value.get(open..))
            .is_some_and(|rest| rest.contains('}'));
        (param.pos == 0 && !value.is_empty() && !interpolated).then_some(value)
    }

    /// Returns how a param's value is made, when the fingerprint does not
    /// fix it: taken from a capture group, or filled in from other params.
    fn dynamic(&self, name: &str) -> Option<String> {
        let param = self.params.iter().find(|param| param.name == name)?;
        if param.pos > 0 {
            return Some(format!(
                "{name} is taken from capture group {}, and only fixed values are taken",
                param.pos
            ));
        }
        let value = param.value.as_deref()?.trim();
        (!value.is_empty() && self.fixed(name).is_none()).then(|| {
            format!(
                "{name} {value:?} is filled in from other params, and only fixed values are taken"
            )
        })
    }

    /// Returns the capture group a param is taken from.
    fn group(&self, name: &str) -> Option<usize> {
        self.params
            .iter()
            .find(|param| param.name == name)
            .map(|param| param.pos)
            .filter(|pos| *pos > 0)
    }
}

/// Converts the fingerprint files, given by path.
///
/// # Errors
///
/// Returns an error if a file is missing or is not a Recog fingerprint
/// file, or if `xml/http_servers.xml` has no fingerprint of a UPnP device.
pub(crate) fn convert(catalog: &Catalog, files: &BTreeMap<String, Vec<u8>>) -> Result<Converted> {
    let mut rules = Vec::new();
    let mut dropped = Vec::new();
    let mut samples = Vec::new();
    for path in FILES {
        let kind = Kind::of(path).context("a fingerprint file without a kind")?;
        let bytes = files
            .get(path)
            .with_context(|| format!("{SOURCE} has no {path}"))?;
        let fingerprints =
            taken(kind, bytes).with_context(|| format!("reading {SOURCE} {path}"))?;
        if kind == Kind::Ssdp && fingerprints.is_empty() {
            bail!("{SOURCE} {path} has no fingerprint whose pattern has {UPNP:?}");
        }
        let mut patterns: HashMap<&str, usize> = HashMap::new();
        for fingerprint in &fingerprints {
            *patterns.entry(&fingerprint.pattern).or_default() += 1;
        }
        for fingerprint in &fingerprints {
            let name = format!("{path} {}", fingerprint.pattern);
            if kind == Kind::Ssdp {
                samples.extend(fingerprint.examples.iter().map(|example| Sample {
                    file: RuleFile::Ssdp,
                    rule: name.clone(),
                    text: example.text.clone(),
                }));
            }
            if patterns.get(fingerprint.pattern.as_str()) > Some(&1) {
                dropped.push(drop_rule(
                    &name,
                    "another fingerprint of the file has the same pattern, so the two cannot have an `id` each",
                    Vec::new(),
                ));
                continue;
            }
            let outcome = convert_one(catalog, kind, fingerprint);
            dropped.extend(
                outcome
                    .dropped
                    .into_iter()
                    .map(|(field, reason, unmapped)| Dropped {
                        source: SOURCE.to_owned(),
                        rule: name.clone(),
                        field,
                        reason,
                        unmapped,
                    }),
            );
            if let Some(rule) = outcome.rule {
                rules.push(SourceRule { name, rule });
            }
        }
    }
    Ok(Converted {
        source: SOURCE.to_owned(),
        rules,
        eol: Vec::new(),
        dropped,
        samples,
    })
}

/// Reads the fingerprints of a file that the build takes.
fn taken(kind: Kind, bytes: &[u8]) -> Result<Vec<Fingerprint>> {
    let mut fingerprints = parse(bytes)?;
    fingerprints.retain(|fingerprint| kind.takes(fingerprint));
    Ok(fingerprints)
}

/// Returns what the build reads of a fetched file, in a form two versions
/// of the file can be compared in: of `xml/http_servers.xml`, the
/// fingerprints of UPnP devices, in no particular order; of any other file,
/// or one that cannot be read, its bytes.
pub(crate) fn read_by_build(path: &str, bytes: &[u8]) -> Vec<u8> {
    let Some(kind) = Kind::of(path).filter(|kind| *kind == Kind::Ssdp) else {
        return bytes.to_vec();
    };
    match taken(kind, bytes) {
        Ok(mut fingerprints) => {
            fingerprints.sort_unstable();
            format!("{fingerprints:?}").into_bytes()
        }
        Err(_) => bytes.to_vec(),
    }
}

fn drop_rule(name: &str, reason: &str, unmapped: Vec<Unmapped>) -> Dropped {
    Dropped {
        source: SOURCE.to_owned(),
        rule: name.to_owned(),
        field: None,
        reason: reason.to_owned(),
        unmapped,
    }
}

/// What one fingerprint gives: a rule, or none, and the entries of the
/// dropped list as `(field, reason, unmapped names)`.
#[derive(Debug, Default)]
struct FingerprintOutcome {
    rule: Option<Rule>,
    dropped: Vec<(Option<String>, String, Vec<Unmapped>)>,
}

impl FingerprintOutcome {
    fn whole(reason: impl Into<String>, unmapped: Vec<Unmapped>) -> Self {
        Self {
            rule: None,
            dropped: vec![(None, reason.into(), unmapped)],
        }
    }
}

fn convert_one(catalog: &Catalog, kind: Kind, fingerprint: &Fingerprint) -> FingerprintOutcome {
    let mut inline = String::new();
    for flag in &fingerprint.flags {
        match flag.as_str() {
            "REG_ICASE" => inline.push_str("(?i)"),
            "REG_MULTILINE" => inline.push_str("(?m)"),
            other => {
                return FingerprintOutcome::whole(format!("unknown flag {other:?}"), Vec::new());
            }
        }
    }
    let (txt_key, pattern) = if kind == Kind::Mdns {
        match split_txt_key(&fingerprint.pattern) {
            Some((key, _)) if !TXT_KEYS.iter().any(|known| known.eq_ignore_ascii_case(key)) => {
                return FingerprintOutcome::whole(
                    format!("TXT key {key:?} is not taken"),
                    Vec::new(),
                );
            }
            Some((key, value_pattern)) => (Some(key.to_owned()), value_pattern),
            None => {
                return FingerprintOutcome::whole(
                    "the pattern does not start with `^<TXT key>=`",
                    Vec::new(),
                );
            }
        }
    } else {
        (None, fingerprint.pattern.clone())
    };
    let pattern = format!("{inline}{pattern}");
    let regex = match compile_pattern("pattern", &pattern) {
        Ok(regex) => regex,
        Err(error) => return FingerprintOutcome::whole(error.to_string(), Vec::new()),
    };

    let mut dropped = Vec::new();
    let mut unmapped_all = Vec::new();
    let mut empty = |field: &str, reason: String, unmapped: Vec<Unmapped>| {
        unmapped_all.extend(unmapped.iter().cloned());
        dropped.push((Some(field.to_owned()), reason, unmapped));
    };
    let mut result = Outcome::default();

    if let Some(name) = fingerprint.fixed("hw.vendor") {
        match catalog.maps.vendor(SOURCE, name) {
            Some(vendor) => result.vendor = Some(vendor.to_owned()),
            None => empty(
                "vendor",
                format!("{VENDOR_MAP} does not map hw.vendor {name:?}"),
                vec![unmapped(VENDOR_MAP, name)],
            ),
        }
    } else if let Some(reason) = fingerprint.dynamic("hw.vendor") {
        empty("vendor", reason, Vec::new());
    }
    let device = fingerprint
        .fixed("hw.device")
        .map(|name| ("hw.device", name))
        .or_else(|| {
            fingerprint
                .fixed("os.device")
                .map(|name| ("os.device", name))
        });
    if let Some((param, name)) = device {
        match catalog.maps.device_type(SOURCE, name) {
            Some(device_type) => result.device_type = Some(device_type),
            None => empty(
                "device_type",
                format!("{DEVICE_TYPE_MAP} does not map {param} {name:?}"),
                vec![unmapped(DEVICE_TYPE_MAP, name)],
            ),
        }
    } else if let Some(reason) = dynamic_of(fingerprint, &["hw.device", "os.device"]) {
        empty("device_type", reason, Vec::new());
    }
    let os = OsKey {
        vendor: fingerprint.fixed("os.vendor").map(str::to_owned),
        family: fingerprint.fixed("os.family").map(str::to_owned),
        product: fingerprint.fixed("os.product").map(str::to_owned),
    };
    // `os.vendor` alone names a company, not an operating system.
    if os.family.is_some() || os.product.is_some() {
        match catalog.maps.os(SOURCE, &os) {
            Some(mapping) => {
                result.os_family = Some(mapping.family);
                result.os_name.clone_from(&mapping.name);
            }
            None => empty(
                "os_family",
                format!("{OS_MAP} does not map {}", os.describe()),
                vec![unmapped(OS_MAP, &os.describe())],
            ),
        }
    } else if let Some(reason) = dynamic_of(fingerprint, &["os.family", "os.product"]) {
        empty("os_family", reason, Vec::new());
    }
    if let Some(version) = fingerprint.fixed("os.version") {
        if result.os_name.is_none() {
            empty(
                "os_version",
                format!("os.version {version:?} has no OS name to belong to"),
                Vec::new(),
            );
        } else {
            result.os_version = Some(version.to_owned());
        }
    } else if let Some(reason) = fingerprint.dynamic("os.version") {
        empty("os_version", reason, Vec::new());
    }

    let mut product = None;
    let mut version_group = None;
    if kind == Kind::Ssh {
        if let Some(name) = fingerprint.fixed("service.product") {
            let name = match fingerprint.fixed("service.vendor") {
                Some(vendor) => format!("{vendor}:{name}"),
                None => name.to_owned(),
            };
            match catalog.product(SOURCE, &name) {
                Some(mapped) => product = Some(mapped.to_owned()),
                None => empty(
                    "product",
                    format!("products.jsonl does not map {name:?}"),
                    vec![unmapped("products.jsonl", &name)],
                ),
            }
        } else if let Some(reason) = fingerprint.dynamic("service.product") {
            empty("product", reason, Vec::new());
        }
        if let Some(group) = fingerprint.group("service.version") {
            if product.is_some() {
                version_group = Some(group);
            } else {
                empty(
                    "version_group",
                    "the rule has no product for the version to belong to".to_owned(),
                    Vec::new(),
                );
            }
        }
    }

    if result.is_empty() && product.is_none() {
        let reason = if dropped.is_empty() {
            "the fingerprint gives no fixed hw.vendor, device, operating system or SSH product"
                .to_owned()
        } else {
            let reasons: Vec<_> = dropped
                .iter()
                .map(|(_, reason, _)| reason.as_str())
                .collect();
            format!(
                "nothing is left to give once these are left out: {}",
                reasons.join("; ")
            )
        };
        return FingerprintOutcome::whole(reason, unmapped_all);
    }
    if let Some(reason) =
        example_mismatch(kind, fingerprint, &regex, txt_key.as_deref(), version_group)
    {
        return FingerprintOutcome::whole(reason, Vec::new());
    }

    let grade = if result.device_type.is_some()
        || result.os_family.is_some()
        || result.os_name.is_some()
        || product.is_some()
    {
        Grade::Medium
    } else {
        Grade::Low
    };
    let digest = sha256_hex(fingerprint.pattern.as_bytes());
    let id = format!(
        "{}-{}",
        kind.id_prefix(),
        digest.get(..ID_DIGITS).unwrap_or(&digest)
    );
    let rule = match kind {
        Kind::DhcpVendorClass => Rule::DhcpVendorClass(DhcpVendorClassRule {
            id,
            pattern,
            result,
            grade,
        }),
        Kind::Mdns => Rule::Mdns(MdnsRule {
            id,
            service: None,
            txt_key,
            pattern: Some(pattern),
            result,
            grade,
            evidence: Vec::new(),
        }),
        Kind::Ssh => Rule::Ssh(SshRule {
            id,
            pattern,
            result: (!result.is_empty()).then_some(result),
            product,
            version_group,
            grade,
        }),
        Kind::Ssdp => Rule::Ssdp(SsdpRule {
            id,
            pattern,
            result,
            grade,
            evidence: Vec::new(),
        }),
    };
    FingerprintOutcome {
        rule: Some(rule),
        dropped,
    }
}

/// Returns why the first of `params` that the fingerprint does not fix
/// gives nothing, when one of them is made rather than fixed.
fn dynamic_of(fingerprint: &Fingerprint, params: &[&str]) -> Option<String> {
    params.iter().find_map(|param| fingerprint.dynamic(param))
}

fn unmapped(table: &'static str, name: &str) -> Unmapped {
    Unmapped {
        table,
        name: name.to_owned(),
    }
}

/// Splits an mDNS fingerprint's pattern, which is matched against a whole
/// `key=value` TXT string, into its key and a pattern for the value alone.
/// Inline flags before the key stay with the value's pattern.
fn split_txt_key(pattern: &str) -> Option<(&str, String)> {
    let mut rest = pattern;
    let mut head = String::new();
    let mut anchored = false;
    loop {
        if let Some(after) = rest.strip_prefix('^') {
            if anchored {
                return None;
            }
            anchored = true;
            head.push('^');
            rest = after;
        } else if rest.starts_with("(?") && !rest.starts_with("(?:") {
            let end = rest.find(')')?;
            let flags = rest.get(2..end)?;
            if flags.is_empty() || !flags.bytes().all(|byte| byte.is_ascii_alphabetic()) {
                return None;
            }
            head.push_str(rest.get(..=end)?);
            rest = rest.get(end + 1..)?;
        } else {
            break;
        }
    }
    let (key, value) = rest.split_once('=')?;
    let is_key = !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    (anchored && is_key).then(|| (key, format!("{head}{value}")))
}

/// Returns why a converted fingerprint fails one of its examples, if it
/// does. An mDNS example is a whole TXT string, and is matched without its
/// key, as the converted pattern is.
fn example_mismatch(
    kind: Kind,
    fingerprint: &Fingerprint,
    regex: &Regex,
    txt_key: Option<&str>,
    version_group: Option<usize>,
) -> Option<String> {
    for example in &fingerprint.examples {
        let text = match (kind, txt_key) {
            (Kind::Mdns, Some(key)) => match example
                .text
                .split_once('=')
                .filter(|(given, _)| given.eq_ignore_ascii_case(key))
            {
                Some((_, value)) => value,
                None => {
                    return Some(format!(
                        "its example {:?} is not of TXT key {key:?}",
                        example.text
                    ));
                }
            },
            _ => example.text.as_str(),
        };
        let Some(captures) = regex.captures(text) else {
            return Some(format!(
                "the converted pattern does not match its example {text:?}"
            ));
        };
        if let (Some(group), Some(expected)) =
            (version_group, example.expected.get("service.version"))
        {
            let found = captures.get(group).map(|found| found.as_str());
            if found != Some(expected.as_str()) {
                return Some(format!(
                    "`version_group` {group} finds {found:?}, not {expected:?}, in its example {text:?}"
                ));
            }
        }
    }
    None
}

/// Reads a Recog fingerprint file.
fn parse(bytes: &[u8]) -> Result<Vec<Fingerprint>> {
    let text = std::str::from_utf8(bytes).context("the file is not UTF-8")?;
    let document = roxmltree::Document::parse(text).context("the file is not XML")?;
    let root = document.root_element();
    if root.tag_name().name() != "fingerprints" {
        bail!(
            "the root element is <{}>, not <fingerprints>",
            root.tag_name().name()
        );
    }
    let mut fingerprints = Vec::new();
    for node in root.children().filter(|node| node.is_element()) {
        if node.tag_name().name() != "fingerprint" {
            continue;
        }
        let line = document.text_pos_at(node.range().start).row;
        let pattern = node
            .attribute("pattern")
            .with_context(|| format!("the fingerprint at line {line} has no pattern"))?
            .to_owned();
        let flags = node
            .attribute("flags")
            .map(|flags| {
                flags
                    .split([',', '|', ' '])
                    .map(str::trim)
                    .filter(|flag| !flag.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let mut params = Vec::new();
        let mut examples = Vec::new();
        for child in node.children().filter(|node| node.is_element()) {
            match child.tag_name().name() {
                "param" => {
                    let name = child
                        .attribute("name")
                        .with_context(|| format!("a param at line {line} has no name"))?;
                    let pos = child
                        .attribute("pos")
                        .with_context(|| format!("param {name:?} at line {line} has no pos"))?
                        .parse()
                        .with_context(|| format!("param {name:?} at line {line}"))?;
                    params.push(Param {
                        pos,
                        name: name.to_owned(),
                        value: child.attribute("value").map(str::to_owned),
                    });
                }
                "example" => {
                    // An example kept in a file of its own is not checked.
                    if child.attribute("_filename").is_some() {
                        continue;
                    }
                    let mut text = child.text().unwrap_or_default().to_owned();
                    if child.attribute("_encoding") == Some("base64") {
                        let decoded = BASE64_STANDARD
                            .decode(text.split_whitespace().collect::<String>())
                            .with_context(|| format!("an example at line {line}"))?;
                        text = String::from_utf8_lossy(&decoded).into_owned();
                    }
                    let expected = child
                        .attributes()
                        .filter(|attribute| !attribute.name().starts_with('_'))
                        .map(|attribute| {
                            (attribute.name().to_owned(), attribute.value().to_owned())
                        })
                        .collect();
                    examples.push(Example { text, expected });
                }
                _ => {}
            }
        }
        fingerprints.push(Fingerprint {
            pattern,
            flags,
            params,
            examples,
        });
    }
    Ok(fingerprints)
}
