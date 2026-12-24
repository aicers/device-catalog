//! How the sources become rules: IEEE's copies, Recog's fingerprints and
//! uap-core's regexes, each from small files made for the test.

use std::collections::BTreeMap;

use device_catalog_build::{
    catalog::{Catalog, Dropped},
    convert::{Conversion, Inputs, convert},
    pack::{Built, Pack, build},
    version::Version,
};
use jiff::Timestamp;
use serde_json::{Value, json};

use crate::repo::{BUILT_AT, Repo, normalize_rows, source};

pub(crate) const SSH: &str = "xml/ssh_banners.xml";
pub(crate) const DHCP: &str = "xml/dhcp_vendor_class.xml";
pub(crate) const MDNS: &str = "xml/mdns_device-info_txt.xml";
pub(crate) const HTTP: &str = "xml/http_servers.xml";

/// Recog's SSH banners, one fingerprint for each case.
pub(crate) const SSH_XML: &str = r#"<?xml version="1.0"?>
<fingerprints matches="ssh.banner" protocol="ssh">
  <fingerprint pattern="^OpenSSH_([\w.]+) Ubuntu-(\S+)$">
    <description>OpenSSH on Ubuntu</description>
    <example service.version="8.2p1">OpenSSH_8.2p1 Ubuntu-4ubuntu0.5</example>
    <param pos="0" name="service.vendor" value="OpenBSD"/>
    <param pos="0" name="service.product" value="OpenSSH"/>
    <param pos="1" name="service.version"/>
    <param pos="0" name="service.cpe23" value="cpe:/a:openbsd:openssh:{service.version}"/>
    <param pos="0" name="os.vendor" value="Ubuntu"/>
    <param pos="0" name="os.family" value="Linux"/>
    <param pos="0" name="os.product" value="Linux"/>
    <param pos="0" name="os.version" value="20.04"/>
  </fingerprint>
  <fingerprint pattern="^OpenSSH_9\.6 Ubuntu$">
    <description>A version the table already has</description>
    <example>OpenSSH_9.6 Ubuntu</example>
    <param pos="0" name="os.vendor" value="Ubuntu"/>
    <param pos="0" name="os.family" value="Linux"/>
    <param pos="0" name="os.product" value="Linux"/>
    <param pos="0" name="os.version" value="24.04"/>
  </fingerprint>
  <fingerprint pattern="^OpenSSH_8\.2 focal$">
    <description>A version another rule adds too</description>
    <param pos="0" name="os.vendor" value="Ubuntu"/>
    <param pos="0" name="os.family" value="Linux"/>
    <param pos="0" name="os.product" value="Linux"/>
    <param pos="0" name="os.version" value="20.04"/>
  </fingerprint>
  <fingerprint pattern="^OpenSSH_fixed$">
    <description>A product alone, with a fixed version</description>
    <param pos="0" name="service.vendor" value="OpenBSD"/>
    <param pos="0" name="service.product" value="OpenSSH"/>
    <param pos="0" name="service.version" value="1.0"/>
  </fingerprint>
  <fingerprint pattern="^Cisco-([\d.]+)$">
    <description>Cisco's SSH</description>
    <example service.version="1.25">Cisco-1.25</example>
    <param pos="0" name="service.vendor" value="Cisco"/>
    <param pos="0" name="service.product" value="SSH"/>
    <param pos="1" name="service.version"/>
  </fingerprint>
  <fingerprint pattern="^Sun_SSH_([\d.]+)$">
    <description>Sun's SSH, a product of the same name</description>
    <param pos="0" name="service.vendor" value="Sun"/>
    <param pos="0" name="service.product" value="SSH"/>
    <param pos="1" name="service.version"/>
  </fingerprint>
  <fingerprint pattern="^Cleo (\S+)/(\S+)$">
    <description>A product from a capture group</description>
    <param pos="0" name="service.vendor" value="Cleo"/>
    <param pos="1" name="service.product"/>
    <param pos="2" name="service.version"/>
  </fingerprint>
  <fingerprint pattern="^Acme_SSH_([\d.]+)$">
    <description>A product no table maps, beside a device</description>
    <param pos="0" name="service.vendor" value="Acme"/>
    <param pos="0" name="service.product" value="SSH"/>
    <param pos="1" name="service.version"/>
    <param pos="0" name="hw.device" value="Printer"/>
  </fingerprint>
  <fingerprint pattern="^dropbear$" flags="REG_ICASE">
    <description>REG_ICASE</description>
    <example>DropBear</example>
    <param pos="0" name="hw.vendor" value="HP"/>
  </fingerprint>
  <fingerprint pattern="^multi$" flags="REG_MULTILINE">
    <description>REG_MULTILINE</description>
    <example>first
multi</example>
    <param pos="0" name="hw.vendor" value="HP"/>
  </fingerprint>
  <fingerprint pattern="^newline$" flags="REG_DOT_NEWLINE">
    <description>A flag the build does not know</description>
    <param pos="0" name="hw.vendor" value="HP"/>
  </fingerprint>
  <fingerprint pattern="^(?&lt;!a)b$">
    <description>Look-behind, which does not compile</description>
    <param pos="0" name="hw.vendor" value="HP"/>
  </fingerprint>
  <fingerprint pattern="^RaspberryOS$">
    <description>os.vendor alone, and no hw.vendor</description>
    <param pos="0" name="os.vendor" value="Apple"/>
  </fingerprint>
  <fingerprint pattern="^wrong example$">
    <description>An example the pattern does not match</description>
    <example>right example</example>
    <param pos="0" name="hw.vendor" value="HP"/>
  </fingerprint>
</fingerprints>
"#;

pub(crate) const DHCP_XML: &str = r#"<?xml version="1.0"?>
<fingerprints matches="dhcp_vendor_class" protocol="dhcp">
  <fingerprint pattern="^android-dhcp-([\d.]+)$">
    <description>Android, its version from a capture group</description>
    <example os.version="13">android-dhcp-13</example>
    <param pos="0" name="os.vendor" value="Google"/>
    <param pos="0" name="os.family" value="Linux"/>
    <param pos="0" name="os.product" value="Android"/>
    <param pos="1" name="os.version"/>
  </fingerprint>
  <fingerprint pattern="^chromeos$">
    <description>Chrome OS</description>
    <example>chromeos</example>
    <param pos="0" name="os.vendor" value="Google"/>
    <param pos="0" name="os.family" value="Linux"/>
    <param pos="0" name="os.product" value="Chrome OS"/>
  </fingerprint>
  <fingerprint pattern="^HP LaserJet (\w+)$">
    <description>A printer, its model filled in</description>
    <example hw.model="M404">HP LaserJet M404</example>
    <param pos="0" name="hw.vendor" value="HP"/>
    <param pos="0" name="hw.device" value="Printer"/>
    <param pos="1" name="hw.model"/>
    <param pos="0" name="hw.product" value="LaserJet {hw.model}"/>
  </fingerprint>
  <fingerprint pattern="^HP$">
    <description>A vendor alone</description>
    <param pos="0" name="hw.vendor" value="HP"/>
  </fingerprint>
  <fingerprint pattern="^Nobody Printer$">
    <description>A vendor no table maps, beside a device</description>
    <param pos="0" name="hw.vendor" value="Nobody"/>
    <param pos="0" name="hw.device" value="Printer"/>
  </fingerprint>
  <fingerprint pattern="^Tru64$">
    <description>An operating system no table maps, and its version</description>
    <param pos="0" name="os.vendor" value="HP"/>
    <param pos="0" name="os.family" value="Unix"/>
    <param pos="0" name="os.product" value="Tru64 Unix"/>
    <param pos="0" name="os.version" value="5.1"/>
    <param pos="0" name="os.device" value="Router"/>
  </fingerprint>
  <fingerprint pattern="^(\w+) Printer (\w+)$">
    <description>A vendor from a capture group, a version filled in</description>
    <example>Acme Printer M1</example>
    <param pos="1" name="hw.vendor"/>
    <param pos="0" name="hw.device" value="Printer"/>
    <param pos="2" name="hw.model"/>
    <param pos="0" name="os.version" value="{hw.model}"/>
  </fingerprint>
</fingerprints>
"#;

pub(crate) const MDNS_XML: &str = r#"<?xml version="1.0"?>
<fingerprints matches="mdns.device-info.txt" protocol="mdns">
  <fingerprint pattern="^model=MacBookPro15,2$">
    <description>A MacBook Pro</description>
    <example>model=MacBookPro15,2</example>
    <param pos="0" name="hw.vendor" value="Apple"/>
    <param pos="0" name="hw.device" value="Laptop"/>
    <param pos="0" name="os.vendor" value="Apple"/>
    <param pos="0" name="os.family" value="Mac OS X"/>
    <param pos="0" name="os.product" value="Mac OS X"/>
  </fingerprint>
  <fingerprint pattern="(?i)^usb_MDL=LaserJet">
    <description>Flags before the key</description>
    <example>usb_MDL=laserjet pro</example>
    <param pos="0" name="hw.vendor" value="HP"/>
  </fingerprint>
  <fingerprint pattern="^osxvers=19">
    <description>A key that is not taken</description>
    <example>osxvers=19</example>
    <param pos="0" name="os.vendor" value="Apple"/>
    <param pos="0" name="os.family" value="Mac OS X"/>
    <param pos="0" name="os.product" value="Mac OS X"/>
  </fingerprint>
  <fingerprint pattern="model=Unanchored">
    <description>No anchor before the key</description>
    <param pos="0" name="hw.vendor" value="Apple"/>
  </fingerprint>
</fingerprints>
"#;

/// Recog's HTTP servers: fingerprints of UPnP devices as Recog writes them
/// (BSD-2-Clause, Rapid7), one for each case, two that are not of a UPnP
/// device, and one whose pattern has `upnp` in another case.
pub(crate) const HTTP_XML: &str = r#"<?xml version='1.0' encoding='UTF-8'?>
<fingerprints matches="http_header.server" protocol="http">
  <fingerprint pattern="^Transmission$">
    <description>Not a UPnP device, and nothing but a service</description>
    <example>Transmission</example>
    <param pos="0" name="service.vendor" value="TransmissionBT"/>
    <param pos="0" name="service.product" value="Transmission"/>
  </fingerprint>
  <fingerprint pattern="^HP-ChaiSOE/1\.0$">
    <description>Not a UPnP device, though it names a vendor</description>
    <example>HP-ChaiSOE/1.0</example>
    <param pos="0" name="hw.vendor" value="HP"/>
    <param pos="0" name="hw.device" value="Printer"/>
  </fingerprint>
  <fingerprint pattern="^sonos upnp/([\d.]+)$">
    <description>Not taken: `upnp` is not `UPnP`, though the rule would give a result</description>
    <example>sonos upnp/1.0</example>
    <param pos="0" name="hw.vendor" value="Sonos"/>
    <param pos="0" name="hw.device" value="Network Audio"/>
  </fingerprint>
  <fingerprint pattern="(?i)^Linux UPnP/1.0 Sonos/([\d\.\-a-z]+) \(ZP(S?\d+)\)$">
    <description>Sonos PLAY</description>
    <example hw.model="S1" hw.version="39.2-47040c">Linux UPnP/1.0 Sonos/39.2-47040c (ZPS1)</example>
    <example hw.model="120" hw.version="34.16-37101">Linux UPnP/1.0 Sonos/34.16-37101 (ZP120)</example>
    <param pos="0" name="hw.vendor" value="Sonos"/>
    <param pos="0" name="hw.product" value="PLAY"/>
    <param pos="0" name="hw.device" value="Network Audio"/>
    <param pos="1" name="hw.version"/>
    <param pos="2" name="hw.model"/>
    <param pos="0" name="os.product" value="Linux"/>
  </fingerprint>
  <fingerprint pattern="^Roku UPnP/\S+ MiniUPnPd/([\d\.]+)$">
    <description>Roku without a version</description>
    <example service.version="1.4">Roku UPnP/1.0 MiniUPnPd/1.4</example>
    <param pos="0" name="hw.vendor" value="Roku"/>
    <param pos="0" name="hw.product" value="Roku"/>
    <param pos="0" name="hw.device" value="Media Server"/>
    <param pos="0" name="service.vendor" value="MiniUPnP Project"/>
    <param pos="0" name="service.product" value="MiniUPnPd"/>
    <param pos="1" name="service.version"/>
  </fingerprint>
  <fingerprint pattern="(?i)^(RT-\w+) UPnP/\S+ MiniUPnPd/([\d.]+)$">
    <description>Asus WAP UPnP Server: os.device, and an OS from a capture group</description>
    <example service.version="1.2" os.product="RT-G32">RT-G32 UPnP/1.0 MiniUPnPd/1.2</example>
    <param pos="0" name="service.vendor" value="MiniUPnP Project"/>
    <param pos="0" name="service.product" value="MiniUPnPd"/>
    <param pos="2" name="service.version"/>
    <param pos="0" name="os.vendor" value="Asus"/>
    <param pos="1" name="os.product"/>
    <param pos="0" name="os.device" value="WAP"/>
  </fingerprint>
  <fingerprint pattern="^UPnP/\S+, DLNADOC/\S+, Platinum/(\S+)$">
    <description>Xbox Media Center UPnP Server: a service alone</description>
    <example service.version="0.5.1">UPnP/1.0, DLNADOC/1.50, Platinum/0.5.1</example>
    <param pos="0" name="service.vendor" value="Microsoft"/>
    <param pos="0" name="service.product" value="XBMC"/>
    <param pos="1" name="service.version"/>
  </fingerprint>
  <fingerprint pattern="(?i)^Ubuntu\/([\d\.]+) UPnP/\S+ MiniUPnPd/(\S+)$">
    <description>miniupnpd on an Ubuntu variant, its version captured</description>
    <example os.version="10.04" service.version="1.0">Ubuntu/10.04 UPnP/1.0 miniupnpd/1.0</example>
    <param pos="0" name="service.vendor" value="MiniUPnP Project"/>
    <param pos="0" name="service.product" value="MiniUPnPd"/>
    <param pos="2" name="service.version"/>
    <param pos="0" name="os.vendor" value="Ubuntu"/>
    <param pos="0" name="os.product" value="Linux"/>
    <param pos="1" name="os.version"/>
  </fingerprint>
  <fingerprint pattern="(?i)^Ubuntu\/bionic UPnP/\S+ MiniUPnPd/(\S+)$">
    <description>miniupnpd on an Ubuntu bionic/18.04, its version fixed</description>
    <example os.version="18.04" service.version="1.4">Ubuntu/bionic UPnP/1.0 MiniUPnPd/1.4</example>
    <param pos="0" name="service.vendor" value="MiniUPnP Project"/>
    <param pos="0" name="service.product" value="MiniUPnPd"/>
    <param pos="1" name="service.version"/>
    <param pos="0" name="os.vendor" value="Ubuntu"/>
    <param pos="0" name="os.product" value="Linux"/>
    <param pos="0" name="os.version" value="18.04"/>
  </fingerprint>
  <fingerprint pattern="^Linux/(\S+\-axis[^,]+), UPnP/[\d\.]+, Portable SDK for UPnP devices/(\S+)$">
    <description>Axis Network Camera</description>
    <example os.version="4.9.94-axis5" service.version="1.6.22">Linux/4.9.94-axis5, UPnP/1.0, Portable SDK for UPnP devices/1.6.22</example>
    <param pos="0" name="hw.vendor" value="AXIS"/>
    <param pos="0" name="hw.device" value="IP Camera"/>
    <param pos="0" name="os.vendor" value="AXIS"/>
    <param pos="0" name="os.device" value="IP Camera"/>
    <param pos="0" name="os.family" value="Linux"/>
    <param pos="0" name="os.product" value="Linux"/>
    <param pos="1" name="os.version"/>
    <param pos="0" name="service.product" value="libupnp"/>
    <param pos="2" name="service.version"/>
  </fingerprint>
  <fingerprint pattern="^Linux/(\S+), UPnP/[\d\.]+, Portable SDK for UPnP devices/(\S+)$">
    <description>Portable SDK for UPnP Server - Linux</description>
    <example service.version="1.6.17" os.version="2.4.20-46.7asp">Linux/2.4.20-46.7asp, UPnP/1.0, Portable SDK for UPnP devices/1.6.17</example>
    <example service.version="1.6.22" os.version="4.9.94-axis5">Linux/4.9.94-axis5, UPnP/1.0, Portable SDK for UPnP devices/1.6.22</example>
    <param pos="0" name="service.vendor" value="libupnp Project"/>
    <param pos="0" name="service.product" value="libupnp"/>
    <param pos="2" name="service.version"/>
    <param pos="0" name="os.vendor" value="Linux"/>
    <param pos="0" name="os.product" value="Linux"/>
    <param pos="1" name="os.version"/>
  </fingerprint>
</fingerprints>
"#;

/// A few parsers of uap-core's `regexes.yaml` (Apache-2.0, Google Inc.),
/// enough for the user agents below, and one ua-parser cannot use.
pub(crate) const REGEXES_YAML: &str = r#"user_agent_parsers:
  - regex: '(EdgiOS|EdgA)/(\d+)(?:\.(\d+)|)(?:\.(\d+)|)(?:\.(\d+)|)'
    family_replacement: 'Edge Mobile'
  - regex: '(Chrome)/(\d+)\.(\d+)\.(\d+)\.(\d+) Mobile(?:[ /]|$)'
    family_replacement: 'Chrome Mobile'
  - regex: '(Firefox)/(\d+)\.(\d+)(?:\.(\d+)|$)'
  - regex: '(?<!x)broken'
  - regex: '(Chromium|Chrome)/(\d+)\.(\d+)(?:\.(\d+)|)(?:\.(\d+)|)'
  - regex: '(iPod|iPhone|iPad).{1,200}Version/(\d+)\.(\d+)(?:\.(\d+)|).{1,200}[ +]Safari'
    family_replacement: 'Mobile Safari'
  - regex: '\b(curl|Wget)(?:[ /](\d+)(?:\.(\d+)|)(?:\.(\d+)|)|)'
os_parsers:
  - regex: '(Windows NT 10\.0)'
    os_replacement: 'Windows'
  - regex: '(CPU[ +]OS|iPhone[ +]OS|CPU[ +]iPhone|CPU IPhone OS|CPU iPad OS)[ +]+(\d+)[_\.](\d+)(?:[_\.](\d+)|)'
    os_replacement: 'iOS'
  - regex: '(Android)[ \-/](\d+)(?:\.(\d+)|)(?:[.\-]([a-z0-9]+)|)'
  - regex: '(Ubuntu|Fedora)'
  - regex: '(Linux)(?:[ /](\d+)\.(\d+)(?:\.(\d+)|)|)'
device_parsers:
  - regex: '(iPhone)(?:;| Simulator;)'
    device_replacement: 'iPhone'
    brand_replacement: 'Apple'
    model_replacement: 'iPhone'
  - regex: 'android'
    regex_flag: 'i'
    device_replacement: 'Generic Smartphone'
"#;

const WINDOWS_CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const IPHONE_SAFARI: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1";
const ANDROID_CHROME: &str = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36";
const UBUNTU_FIREFOX: &str =
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
const CURL: &str = "curl/8.5.0";

/// A repository with the sources `recog` and `uap-core` and the names and
/// mappings the files above use.
pub(crate) fn repo() -> Repo {
    let repo = Repo::new();
    repo.source("recog", &source("recog"));
    repo.source("uap-core", &source("uap-core"));
    let mut names = normalize_rows();
    names.extend([
        json!({"kind": "os_name", "value": "Android", "family": "android"}),
        json!({"kind": "os_name", "value": "ChromeOS", "family": "chromeos"}),
        json!({"kind": "os_name", "value": "macOS", "family": "macos"}),
        json!({"kind": "os_name", "value": "iOS", "family": "ios"}),
        json!({"kind": "vendor", "value": "HP"}),
        json!({"kind": "vendor", "value": "Sonos"}),
        json!({"kind": "vendor", "value": "Roku"}),
        json!({"kind": "vendor", "value": "Axis Communications"}),
        json!({"kind": "product", "value": "cisco:ssh"}),
        json!({"kind": "product", "value": "sun:ssh"}),
        json!({"kind": "product", "value": "google:chrome"}),
        json!({"kind": "product", "value": "mozilla:firefox"}),
        json!({"kind": "product", "value": "apple:safari"}),
        json!({"kind": "product", "value": "haxx:curl"}),
    ]);
    repo.table("normalize", &names);
    repo.table(
        "vendor_map",
        &[
            json!({"source": "recog", "name": "Apple", "vendor": "Apple"}),
            json!({"source": "recog", "name": "HP", "vendor": "HP"}),
            json!({"source": "recog", "name": "Sonos", "vendor": "Sonos"}),
            json!({"source": "recog", "name": "Roku", "vendor": "Roku"}),
            json!({"source": "recog", "name": "AXIS", "vendor": "Axis Communications"}),
        ],
    );
    let os = |vendor: &str, family: &str, product: &str, os_family: &str, name: &str| {
        let mut row = json!({"source": "recog", "os.vendor": vendor, "os.family": family,
            "os.product": product, "os_family": os_family});
        if !name.is_empty() {
            row["os_name"] = json!(name);
        }
        row
    };
    repo.table(
        "os_map",
        &[
            os("Ubuntu", "Linux", "Linux", "linux", "Ubuntu"),
            os("Google", "Linux", "Android", "android", "Android"),
            os("Google", "Linux", "Chrome OS", "chromeos", "ChromeOS"),
            os("Apple", "Mac OS X", "Mac OS X", "macos", "macOS"),
            os("AXIS", "Linux", "Linux", "linux", ""),
            json!({"source": "recog", "os.vendor": "Ubuntu", "os.product": "Linux", "os_family": "linux",
                "os_name": "Ubuntu"}),
            json!({"source": "recog", "os.vendor": "Linux", "os.product": "Linux", "os_family": "linux"}),
            json!({"source": "recog", "os.product": "Linux", "os_family": "linux"}),
        ],
    );
    repo.table(
        "device_type_map",
        &[
            json!({"source": "recog", "name": "Printer", "device_type": "printer"}),
            json!({"source": "recog", "name": "Laptop", "device_type": "workstation"}),
            json!({"source": "recog", "name": "Network Audio", "device_type": "media"}),
            json!({"source": "recog", "name": "Media Server", "device_type": "media"}),
            json!({"source": "recog", "name": "WAP", "device_type": "network"}),
            json!({"source": "recog", "name": "IP Camera", "device_type": "iot"}),
        ],
    );
    let product = |source: &str, name: &str, product: &str| json!({"source": source, "name": name, "product": product});
    repo.table(
        "products",
        &[
            product("recog", "OpenBSD:OpenSSH", "openbsd:openssh"),
            product("recog", "Cisco:SSH", "cisco:ssh"),
            product("recog", "Sun:SSH", "sun:ssh"),
            product("uap-core", "Chrome", "google:chrome"),
            product("uap-core", "Chrome Mobile", "google:chrome"),
            product("uap-core", "Firefox", "mozilla:firefox"),
            product("uap-core", "Mobile Safari", "apple:safari"),
            product("uap-core", "curl", "haxx:curl"),
        ],
    );
    let evidence =
        |rule: &str| json!([{"kind": "source_rule", "source": "uap-core", "rule": rule}]);
    repo.table(
        "ua_map",
        &[
            json!({"id": "ua-windows", "field": "os", "family": "Windows", "result": {"os_family": "windows"},
                "grade": "medium", "evidence": evidence(r"os_parsers (Windows NT 10\.0)")}),
            json!({"id": "ua-ubuntu", "field": "os", "family": "Ubuntu", "result": {"os_name": "Ubuntu"},
                "grade": "medium", "evidence": evidence("os_parsers (Ubuntu|Fedora)")}),
            json!({"id": "ua-iphone", "field": "device", "family": "iPhone", "result": {"vendor": "Apple"},
                "grade": "medium", "evidence": evidence("device_parsers (iPhone)(?:;| Simulator;)")}),
        ],
    );
    repo.table("ua_samples", &samples());
    repo
}

/// The representative user agents, with what ua-parser gives for each.
fn samples() -> Vec<Value> {
    vec![
        json!({"user_agent": WINDOWS_CHROME, "families": {"user_agent": "Chrome", "os": "Windows"}}),
        json!({"user_agent": IPHONE_SAFARI,
            "families": {"user_agent": "Mobile Safari", "os": "iOS", "device": "iPhone"}}),
        json!({"user_agent": ANDROID_CHROME,
            "families": {"user_agent": "Chrome Mobile", "os": "Android", "device": "Generic Smartphone"}}),
        json!({"user_agent": UBUNTU_FIREFOX, "families": {"user_agent": "Firefox", "os": "Ubuntu"}}),
        json!({"user_agent": CURL, "families": {"user_agent": "curl"}}),
    ]
}

fn inputs(ssh: &str, dhcp: &str, mdns: &str, regexes: &str) -> Inputs {
    inputs_with_http(ssh, dhcp, mdns, HTTP_XML, regexes)
}

fn inputs_with_http(ssh: &str, dhcp: &str, mdns: &str, http: &str, regexes: &str) -> Inputs {
    let files = |pairs: &[(&str, &str)]| -> BTreeMap<String, Vec<u8>> {
        pairs
            .iter()
            .map(|(path, text)| ((*path).to_owned(), text.as_bytes().to_vec()))
            .collect()
    };
    BTreeMap::from([
        (
            "recog".to_owned(),
            files(&[(SSH, ssh), (DHCP, dhcp), (MDNS, mdns), (HTTP, http)]),
        ),
        ("uap-core".to_owned(), files(&[("regexes.yaml", regexes)])),
    ])
}

fn build_with(
    catalog: &Catalog,
    conversion: Conversion,
    version: &str,
    previous: Option<&Pack>,
) -> Built {
    build(
        catalog,
        conversion,
        version.parse::<Version>().unwrap(),
        Timestamp::from_second(BUILT_AT).unwrap(),
        previous,
    )
    .unwrap_or_else(|error| panic!("{error:#}"))
}

/// Builds the repository from the given inputs.
fn built(repo: &Repo, inputs: &Inputs) -> (Pack, Vec<Dropped>) {
    let catalog = repo.load();
    let conversion = convert(&catalog, inputs).unwrap_or_else(|error| panic!("{error:#}"));
    let built = build_with(&catalog, conversion, "00000000.0", None);
    (Pack::read(&built.pack).unwrap(), built.dropped)
}

pub(crate) fn rows(pack: &Pack, name: &str) -> Vec<Value> {
    std::str::from_utf8(&pack.files[name])
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// The rows of a rule file by the Recog pattern they come from.
fn by_pattern(pack: &Pack, name: &str) -> BTreeMap<String, Value> {
    rows(pack, name)
        .into_iter()
        .map(|row| (row["pattern"].as_str().unwrap().to_owned(), row))
        .collect()
}

/// The dropped entries of a source rule, as `(field, reason)`.
fn dropped_of<'a>(dropped: &'a [Dropped], rule: &str) -> Vec<(Option<&'a str>, &'a str)> {
    dropped
        .iter()
        .filter(|entry| entry.rule == rule)
        .map(|entry| (entry.field.as_deref(), entry.reason.as_str()))
        .collect()
}

fn default_inputs() -> Inputs {
    inputs(SSH_XML, DHCP_XML, MDNS_XML, REGEXES_YAML)
}

#[test]
fn ssh_fingerprints_become_rules_with_products_and_versions() {
    let (pack, dropped) = built(&repo(), &default_inputs());
    let ssh = by_pattern(&pack, "ssh.jsonl");
    let ubuntu = &ssh[r"^OpenSSH_([\w.]+) Ubuntu-(\S+)$"];
    assert_eq!(
        ubuntu["result"],
        json!({"os_family": "linux", "os_name": "Ubuntu", "os_version": "20.04"})
    );
    assert_eq!(ubuntu["product"], "openbsd:openssh");
    assert_eq!(ubuntu["version_group"], 1);
    assert_eq!(ubuntu["grade"], "medium");
    assert!(ubuntu["id"].as_str().unwrap().starts_with("recog-ssh-"));

    // A product alone, its version fixed rather than captured.
    let fixed = &ssh["^OpenSSH_fixed$"];
    assert_eq!(fixed.get("result"), None);
    assert_eq!(fixed.get("version_group"), None);
    assert_eq!(fixed["grade"], "medium");
    // `SSH` is a product of more than one company.
    assert_eq!(ssh[r"^Cisco-([\d.]+)$"]["product"], "cisco:ssh");
    assert_eq!(ssh[r"^Sun_SSH_([\d.]+)$"]["product"], "sun:ssh");

    // A product from a capture group is none, so no version either, and
    // nothing is left.
    let cleo = format!("{SSH} ^Cleo (\\S+)/(\\S+)$");
    assert!(!ssh.contains_key(r"^Cleo (\S+)/(\S+)$"));
    let [(None, reason)] = dropped_of(&dropped, &cleo)[..] else {
        panic!("{dropped:#?}")
    };
    assert!(reason.contains("version"), "{reason}");

    // An unmapped product is left empty, and its version with it.
    let acme = &ssh[r"^Acme_SSH_([\d.]+)$"];
    assert_eq!(acme.get("product"), None);
    assert_eq!(acme.get("version_group"), None);
    assert_eq!(acme["result"], json!({"device_type": "printer"}));
    assert_eq!(acme["grade"], "medium");
    let fields: Vec<_> = dropped_of(&dropped, &format!("{SSH} ^Acme_SSH_([\\d.]+)$"))
        .into_iter()
        .map(|(field, _)| field)
        .collect();
    assert_eq!(fields, [Some("product"), Some("version_group")]);
    let acme = dropped
        .iter()
        .find(|entry| entry.field.as_deref() == Some("product"))
        .unwrap();
    assert_eq!(acme.reason, r#"products.jsonl does not map "Acme:SSH""#);
}

#[test]
fn flags_become_inline_flags_and_others_drop_the_rule() {
    let (pack, dropped) = built(&repo(), &default_inputs());
    let ssh = by_pattern(&pack, "ssh.jsonl");
    // The examples, "DropBear" and a second line "multi", matched too.
    assert_eq!(ssh["(?i)^dropbear$"]["result"], json!({"vendor": "HP"}));
    assert_eq!(ssh["(?m)^multi$"]["result"], json!({"vendor": "HP"}));
    assert_eq!(
        dropped_of(&dropped, &format!("{SSH} ^newline$")),
        [(None, r#"unknown flag "REG_DOT_NEWLINE""#)]
    );
    let [(None, reason)] = dropped_of(&dropped, &format!("{SSH} ^(?<!a)b$"))[..] else {
        panic!("{dropped:#?}")
    };
    assert!(
        reason.starts_with("`pattern` does not compile: look-around"),
        "{reason}"
    );
    let [(None, reason)] = dropped_of(&dropped, &format!("{SSH} ^wrong example$"))[..] else {
        panic!("{dropped:#?}")
    };
    assert!(
        reason.contains("does not match its example \"right example\""),
        "{reason}"
    );
}

#[test]
fn vendors_come_from_hw_vendor_alone() {
    let (pack, dropped) = built(&repo(), &default_inputs());
    // os.vendor names the maker of the operating system, not of the device.
    assert!(!by_pattern(&pack, "ssh.jsonl").contains_key("^RaspberryOS$"));
    let [(None, reason)] = dropped_of(&dropped, &format!("{SSH} ^RaspberryOS$"))[..] else {
        panic!("{dropped:#?}")
    };
    assert!(reason.contains("no fixed hw.vendor"), "{reason}");

    let dhcp = by_pattern(&pack, "dhcp_vendor_class.jsonl");
    // A vendor alone is low; a device beside it is medium. A value filled
    // in from a capture group is no value.
    assert_eq!(dhcp["^HP$"]["result"], json!({"vendor": "HP"}));
    assert_eq!(dhcp["^HP$"]["grade"], "low");
    let printer = &dhcp[r"^HP LaserJet (\w+)$"];
    assert_eq!(
        printer["result"],
        json!({"device_type": "printer", "vendor": "HP"})
    );
    assert_eq!(printer["grade"], "medium");
    // `hw.product` fills no cell, so leaving it out empties none.
    assert_eq!(
        dropped_of(&dropped, &format!("{DHCP} ^HP LaserJet (\\w+)$")),
        []
    );

    // A vendor from a capture group, and a version filled in from another
    // param, empty their cells, and the dropped list says why.
    assert_eq!(
        dhcp[r"^(\w+) Printer (\w+)$"]["result"],
        json!({"device_type": "printer"})
    );
    assert_eq!(
        dropped_of(&dropped, &format!("{DHCP} ^(\\w+) Printer (\\w+)$")),
        [
            (
                Some("os_version"),
                r#"os.version "{hw.model}" is filled in from other params, and only fixed values are taken"#
            ),
            (
                Some("vendor"),
                "hw.vendor is taken from capture group 1, and only fixed values are taken"
            ),
        ]
    );

    // An unmapped vendor is left empty and listed with its name.
    assert_eq!(
        dhcp["^Nobody Printer$"]["result"],
        json!({"device_type": "printer"})
    );
    let entry = dropped
        .iter()
        .find(|entry| entry.rule == format!("{DHCP} ^Nobody Printer$"))
        .unwrap();
    assert_eq!(entry.field.as_deref(), Some("vendor"));
    assert_eq!(
        entry.reason,
        r#"vendor_map.jsonl does not map hw.vendor "Nobody""#
    );
    assert_eq!(entry.unmapped[0].name, "Nobody");
    assert_eq!(entry.unmapped[0].table, "vendor_map.jsonl");
}

#[test]
fn operating_systems_are_mapped_from_vendor_family_and_product() {
    let (pack, dropped) = built(&repo(), &default_inputs());
    let dhcp = by_pattern(&pack, "dhcp_vendor_class.jsonl");
    // Recog calls both Linux; the version from a capture group is none.
    assert_eq!(
        dhcp[r"^android-dhcp-([\d.]+)$"]["result"],
        json!({"os_family": "android", "os_name": "Android"})
    );
    assert_eq!(
        dropped_of(&dropped, &format!("{DHCP} ^android-dhcp-([\\d.]+)$")),
        [(
            Some("os_version"),
            "os.version is taken from capture group 1, and only fixed values are taken"
        )]
    );
    assert_eq!(
        dhcp["^chromeos$"]["result"],
        json!({"os_family": "chromeos", "os_name": "ChromeOS"})
    );
    assert_eq!(dhcp["^chromeos$"]["grade"], "medium");

    // Neither the operating system nor the device maps, so nothing is left.
    assert!(!dhcp.contains_key("^Tru64$"));
    let entry = dropped
        .iter()
        .find(|entry| entry.rule == format!("{DHCP} ^Tru64$"))
        .unwrap();
    assert_eq!(entry.field, None);
    assert!(
        entry.reason.contains(
            r#"os_map.jsonl does not map os.vendor="HP", os.family="Unix", os.product="Tru64 Unix""#
        ),
        "{}",
        entry.reason
    );
    assert!(entry.reason.contains("no OS name"), "{}", entry.reason);
    let tables: Vec<_> = entry.unmapped.iter().map(|name| name.table).collect();
    assert_eq!(tables, ["device_type_map.jsonl", "os_map.jsonl"]);

    // A version of Ubuntu is added to the pack's names once, and one the
    // table has is not added again. 18.04 is the fixed version of an
    // `ssdp.jsonl` rule.
    let versions: Vec<_> = rows(&pack, "normalize.jsonl")
        .into_iter()
        .filter(|row| row["kind"] == "os_version")
        .collect();
    assert_eq!(
        versions,
        [
            json!({"kind": "os_version", "value": "24.04", "os_name": "Ubuntu"}),
            json!({"kind": "os_version", "value": "24H2", "os_name": "Windows 11"}),
            json!({"kind": "os_version", "value": "18.04", "os_name": "Ubuntu"}),
            json!({"kind": "os_version", "value": "20.04", "os_name": "Ubuntu"}),
        ]
    );
    let ssh = by_pattern(&pack, "ssh.jsonl");
    assert_eq!(
        ssh[r"^OpenSSH_9\.6 Ubuntu$"]["result"]["os_version"],
        "24.04"
    );
    assert_eq!(
        ssh[r"^OpenSSH_8\.2 focal$"]["result"]["os_version"],
        "20.04"
    );

    // An end of support row may be of a version only those rules give.
    let repo = repo();
    repo.table(
        "eol",
        &[json!({"id": "eol-focal", "os_name": "Ubuntu", "os_version": "20.04", "eol": "2025-05-31",
            "evidence": crate::repo::evidence()})],
    );
    let (pack, _) = built(&repo, &default_inputs());
    assert_eq!(
        rows(&pack, "eol.jsonl"),
        [
            json!({"id": "eol-focal", "os_name": "Ubuntu", "os_version": "20.04", "eol": "2025-05-31"})
        ]
    );
}

#[test]
fn mdns_rules_match_the_value_of_their_txt_key() {
    let (pack, dropped) = built(&repo(), &default_inputs());
    let mdns = rows(&pack, "mdns.jsonl");
    let mac = mdns.iter().find(|row| row["txt_key"] == "model").unwrap();
    assert_eq!(mac["pattern"], "^MacBookPro15,2$");
    assert_eq!(mac.get("service"), None);
    assert_eq!(
        mac["result"],
        json!({"device_type": "workstation", "os_family": "macos", "os_name": "macOS", "vendor": "Apple"})
    );
    let pattern = regex::Regex::new(mac["pattern"].as_str().unwrap()).unwrap();
    assert!(pattern.is_match("MacBookPro15,2"));
    assert!(!pattern.is_match("model=MacBookPro15,2"));

    let printer = mdns.iter().find(|row| row["txt_key"] == "usb_MDL").unwrap();
    assert_eq!(printer["pattern"], "(?i)^LaserJet");

    assert_eq!(
        dropped_of(&dropped, &format!("{MDNS} ^osxvers=19")),
        [(None, r#"TXT key "osxvers" is not taken"#)]
    );
    assert_eq!(
        dropped_of(&dropped, &format!("{MDNS} model=Unanchored")),
        [(None, "the pattern does not start with `^<TXT key>=`")]
    );
    assert_eq!(mdns.len(), 2);
}

#[test]
fn recog_ids_survive_reordering_and_new_fingerprints() {
    let ids = |ssh: &str| -> BTreeMap<String, String> {
        let (pack, _) = built(&repo(), &inputs(ssh, DHCP_XML, MDNS_XML, REGEXES_YAML));
        by_pattern(&pack, "ssh.jsonl")
            .into_iter()
            .map(|(pattern, row)| (pattern, row["id"].as_str().unwrap().to_owned()))
            .collect()
    };
    let before = ids(SSH_XML);
    // The fingerprints in reverse order, and one more at the start.
    let start = SSH_XML.find("  <fingerprint").unwrap();
    let end = SSH_XML.rfind("</fingerprints>").unwrap();
    let mut fingerprints: Vec<_> = SSH_XML[start..end]
        .split_inclusive("</fingerprint>\n")
        .collect();
    fingerprints.reverse();
    let added = r#"  <fingerprint pattern="^Added$">
    <param pos="0" name="hw.vendor" value="HP"/>
  </fingerprint>
"#;
    let reordered = format!(
        "{}{added}{}{}",
        &SSH_XML[..start],
        fingerprints.concat(),
        &SSH_XML[end..]
    );
    let after = ids(&reordered);
    assert_eq!(after.len(), before.len() + 1);
    for (pattern, id) in &before {
        assert_eq!(after.get(pattern), Some(id), "{pattern}");
    }

    // Two fingerprints of one pattern cannot each have an id.
    let twice = SSH_XML.replace("^Sun_SSH_([\\d.]+)$", "^Cisco-([\\d.]+)$");
    let (pack, dropped) = built(&repo(), &inputs(&twice, DHCP_XML, MDNS_XML, REGEXES_YAML));
    assert!(!by_pattern(&pack, "ssh.jsonl").contains_key(r"^Cisco-([\d.]+)$"));
    assert_eq!(
        dropped_of(&dropped, &format!("{SSH} ^Cisco-([\\d.]+)$")).len(),
        2
    );
}

#[test]
fn every_name_a_rule_gives_is_in_the_packs_names() {
    let (pack, _) = built(&repo(), &default_inputs());
    let names = rows(&pack, "normalize.jsonl");
    let has = |kind: &str, value: &Value| {
        names
            .iter()
            .any(|row| row["kind"] == kind && row["value"] == *value)
    };
    for file in [
        "ssh.jsonl",
        "dhcp_vendor_class.jsonl",
        "mdns.jsonl",
        "ua_map.jsonl",
    ] {
        for row in rows(&pack, file) {
            let result = row.get("result").cloned().unwrap_or_default();
            for (cell, kind) in [
                ("os_name", "os_name"),
                ("os_version", "os_version"),
                ("vendor", "vendor"),
            ] {
                if let Some(value) = result.get(cell) {
                    assert!(has(kind, value), "{file}: {row}");
                }
            }
            if let Some(product) = row.get("product") {
                assert!(has("product", product), "{file}: {row}");
            }
        }
    }
}

#[test]
fn uap_core_becomes_regexes_ua_parser_reads() {
    let (pack, dropped) = built(&repo(), &default_inputs());
    let regexes: Value = serde_json::from_slice(&pack.files["ua/regexes.json"]).unwrap();
    assert_eq!(regexes["user_agent_parsers"].as_array().unwrap().len(), 6);
    assert_eq!(regexes["os_parsers"].as_array().unwrap().len(), 5);
    assert_eq!(regexes["device_parsers"][1]["regex_flag"], "i");
    let uap: Vec<_> = dropped
        .iter()
        .filter(|entry| entry.source == "uap-core")
        .collect();
    let [entry] = uap[..] else {
        panic!("{dropped:#?}")
    };
    assert_eq!(entry.rule, "user_agent_parsers (?<!x)broken");
    assert!(
        entry.reason.starts_with("ua-parser cannot use it"),
        "{}",
        entry.reason
    );

    // The representative user agents, read as REview reads the file.
    let text = std::str::from_utf8(&pack.files["ua/regexes.json"]).unwrap();
    let parsed: ua_parser::Regexes = serde_json::from_str(text).unwrap();
    let extractor = ua_parser::Extractor::try_from(parsed).unwrap();
    let ua_map = rows(&pack, "ua_map.jsonl");
    let products = rows(&pack, "products.jsonl");
    for (user_agent, family, os, product, ua_rule) in [
        (
            WINDOWS_CHROME,
            "Chrome",
            "Windows",
            "google:chrome",
            Some("ua-windows"),
        ),
        (
            IPHONE_SAFARI,
            "Mobile Safari",
            "iOS",
            "apple:safari",
            Some("ua-iphone"),
        ),
        (
            ANDROID_CHROME,
            "Chrome Mobile",
            "Android",
            "google:chrome",
            None,
        ),
        (
            UBUNTU_FIREFOX,
            "Firefox",
            "Ubuntu",
            "mozilla:firefox",
            Some("ua-ubuntu"),
        ),
        (CURL, "curl", "", "haxx:curl", None),
    ] {
        let (found, found_os, device) = extractor.extract(user_agent);
        let found = found.unwrap().family.into_owned();
        assert_eq!(found, family);
        assert_eq!(
            found_os.map(|os| os.os.into_owned()).unwrap_or_default(),
            os
        );
        let mapped = products
            .iter()
            .find(|row| row["source"] == "uap-core" && row["name"] == found.as_str())
            .unwrap();
        assert_eq!(mapped["product"], product);
        if let Some(id) = ua_rule {
            let rule = ua_map.iter().find(|row| row["id"] == id).unwrap();
            let given = match rule["field"].as_str().unwrap() {
                "os" => os.to_owned(),
                _ => device.unwrap().device.into_owned(),
            };
            assert_eq!(rule["family"], given.as_str());
        }
    }
}

#[test]
fn families_no_sample_shows_are_refused() {
    let catalog_error = |repo: &Repo| {
        let catalog = repo.load();
        format!("{:#}", convert(&catalog, &default_inputs()).unwrap_err())
    };
    // A sample whose families ua-parser does not give.
    let wrong_sample = repo();
    let mut wrong = samples();
    wrong[0]["families"]["os"] = json!("Windows 11");
    wrong_sample.table("ua_samples", &wrong);
    let error = catalog_error(&wrong_sample);
    assert!(error.contains(r#"tables/ua_samples.jsonl:1: ua-parser gives the os family Some("Windows"), not "Windows 11""#), "{error}");
    assert!(error.contains(r#"tables/ua_map.jsonl:1: no user agent of ua_samples.jsonl shows ua-parser giving the os family "Windows""#), "{error}");

    // A product row whose family no sample shows.
    let no_curl = repo();
    let mut fewer = samples();
    fewer.pop();
    no_curl.table("ua_samples", &fewer);
    let error = catalog_error(&no_curl);
    assert!(error.contains(r#"user_agent family "curl""#), "{error}");
}

#[test]
fn os_versions_no_sample_shows_are_refused() {
    let row = |family: &str, major: &str, minor: Option<&str>| {
        let mut row = json!({"id": "ua-version", "field": "os", "family": family, "os_major": major,
            "result": {"os_family": "linux"}, "grade": "medium", "evidence": crate::repo::evidence()});
        if let Some(minor) = minor {
            row["os_minor"] = json!(minor);
        }
        row
    };
    let outcome = |samples: &[Value], row: &Value| {
        let repo = repo();
        repo.table("ua_map", std::slice::from_ref(row));
        repo.table("ua_samples", samples);
        convert(&repo.load(), &default_inputs())
            .map(drop)
            .map_err(|error| format!("{error:#}"))
    };
    // ua-parser gives iOS 17 and 5, Android 14 and no minor, and Ubuntu
    // neither.
    let shown = samples();
    for (family, major, minor) in [
        ("iOS", "17", None),
        ("iOS", "17", Some("5")),
        ("Android", "14", None),
        ("Android", "14", Some("")),
    ] {
        let row = row(family, major, minor);
        assert_eq!(outcome(&shown, &row), Ok(()), "{row}");
    }
    for (family, major, minor, described) in [
        ("iOS", "18", None, r#""iOS" with major "18""#),
        ("iOS", "5", None, r#""iOS" with major "5""#),
        (
            "iOS",
            "17",
            Some("6"),
            r#""iOS" with major "17" and minor "6""#,
        ),
        (
            "iOS",
            "17",
            Some(""),
            r#""iOS" with major "17" and no minor"#,
        ),
        (
            "Android",
            "14",
            Some("0"),
            r#""Android" with major "14" and minor "0""#,
        ),
        // The major of one family and the family of another.
        ("Android", "17", None, r#""Android" with major "17""#),
        ("Ubuntu", "24", None, r#""Ubuntu" with major "24""#),
    ] {
        let row = row(family, major, minor);
        let error = outcome(&shown, &row).unwrap_err();
        assert!(
            error.contains(&format!(
                "tables/ua_map.jsonl:1: no user agent of ua_samples.jsonl shows ua-parser giving the os family {described}"
            )),
            "{row}: {error}"
        );
    }

    // One sample must have it all: the major of one and the minor of
    // another do not make a version.
    let mut more = samples();
    let ios_18 = IPHONE_SAFARI.replace("17_5", "18_1");
    more.push(json!({"user_agent": ios_18, "families": {"os": "iOS"}}));
    assert_eq!(outcome(&more, &row("iOS", "18", Some("1"))), Ok(()));
    assert!(outcome(&more, &row("iOS", "18", Some("5"))).is_err());

    // A sample that does not write its OS family shows none.
    let last = more.last_mut().unwrap();
    last["families"] = json!({"device": "iPhone"});
    assert!(outcome(&more, &row("iOS", "18", Some("1"))).is_err());
}

#[test]
fn upnp_http_server_fingerprints_become_ssdp_rules() {
    let (pack, dropped) = built(&repo(), &default_inputs());
    let ssdp = by_pattern(&pack, "ssdp.jsonl");
    // Only the fingerprints whose pattern has `UPnP`, in that case, are
    // taken, and the others are not listed as left out either.
    assert!(!ssdp.contains_key("^Transmission$"));
    assert!(!ssdp.contains_key(r"^HP-ChaiSOE/1\.0$"));
    assert!(!ssdp.contains_key(r"^sonos upnp/([\d.]+)$"));
    assert!(
        dropped
            .iter()
            .all(|entry| !entry.rule.contains("Transmission")
                && !entry.rule.contains("ChaiSOE")
                && !entry.rule.contains("sonos upnp")),
        "{dropped:#?}"
    );

    // A vendor and a kind of device, with `os.product` alone.
    let sonos = &ssdp[r"(?i)^Linux UPnP/1.0 Sonos/([\d\.\-a-z]+) \(ZP(S?\d+)\)$"];
    assert_eq!(
        sonos["result"],
        json!({"device_type": "media", "os_family": "linux", "vendor": "Sonos"})
    );
    assert_eq!(sonos["grade"], "medium");
    assert!(sonos["id"].as_str().unwrap().starts_with("recog-ssdp-"));
    assert_eq!(
        ssdp[r"^Roku UPnP/\S+ MiniUPnPd/([\d\.]+)$"]["result"],
        json!({"device_type": "media", "vendor": "Roku"})
    );
    // `os.device` alone gives the kind of device. `os.vendor` alone names
    // no operating system, and the product it would be read with is taken
    // from a capture group.
    let asus = r"(?i)^(RT-\w+) UPnP/\S+ MiniUPnPd/([\d.]+)$";
    assert_eq!(ssdp[asus]["result"], json!({"device_type": "network"}));
    assert_eq!(
        dropped_of(&dropped, &format!("{HTTP} {asus}")),
        [(
            Some("os_family"),
            "os.product is taken from capture group 1, and only fixed values are taken"
        )]
    );

    // A service alone gives nothing, since `service.*` is not used.
    let xbmc = r"^UPnP/\S+, DLNADOC/\S+, Platinum/(\S+)$";
    assert!(!ssdp.contains_key(xbmc));
    let [(None, reason)] = dropped_of(&dropped, &format!("{HTTP} {xbmc}"))[..] else {
        panic!("{dropped:#?}")
    };
    assert!(reason.contains("gives no fixed hw.vendor"), "{reason}");

    // A version from a capture group is not taken; a fixed one is.
    let captured = r"(?i)^Ubuntu\/([\d\.]+) UPnP/\S+ MiniUPnPd/(\S+)$";
    assert_eq!(
        ssdp[captured]["result"],
        json!({"os_family": "linux", "os_name": "Ubuntu"})
    );
    assert_eq!(
        dropped_of(&dropped, &format!("{HTTP} {captured}")),
        [(
            Some("os_version"),
            "os.version is taken from capture group 1, and only fixed values are taken"
        )]
    );
    assert_eq!(
        ssdp[r"(?i)^Ubuntu\/bionic UPnP/\S+ MiniUPnPd/(\S+)$"]["result"],
        json!({"os_family": "linux", "os_name": "Ubuntu", "os_version": "18.04"})
    );

    // The AXIS camera and the Linux UPnP SDK both match the camera's text,
    // and agree on what they both say.
    let axis =
        &ssdp[r"^Linux/(\S+\-axis[^,]+), UPnP/[\d\.]+, Portable SDK for UPnP devices/(\S+)$"];
    assert_eq!(
        axis["result"],
        json!({"device_type": "iot", "os_family": "linux", "vendor": "Axis Communications"})
    );
    let sdk = &ssdp[r"^Linux/(\S+), UPnP/[\d\.]+, Portable SDK for UPnP devices/(\S+)$"];
    assert_eq!(sdk["result"], json!({"os_family": "linux"}));
    let camera = "Linux/4.9.94-axis5, UPnP/1.0, Portable SDK for UPnP devices/1.6.22";
    for rule in [axis, sdk] {
        let pattern = regex::Regex::new(rule["pattern"].as_str().unwrap()).unwrap();
        assert!(pattern.is_match(camera), "{rule}");
    }

    // Seven of the eleven fingerprints are of UPnP devices: one gives nothing.
    assert_eq!(ssdp.len(), 7);
}

#[test]
fn every_example_of_a_upnp_fingerprint_is_checked() {
    // A fingerprint whose example its pattern does not match is left out.
    let wrong = HTTP_XML.replace(
        "<example service.version=\"1.4\">Roku UPnP/1.0 MiniUPnPd/1.4</example>",
        "<example>Roku UPnP/1.0 SomethingElse/1.4</example>",
    );
    let (pack, dropped) = built(
        &repo(),
        &inputs_with_http(SSH_XML, DHCP_XML, MDNS_XML, &wrong, REGEXES_YAML),
    );
    let roku = r"^Roku UPnP/\S+ MiniUPnPd/([\d\.]+)$";
    assert!(!by_pattern(&pack, "ssdp.jsonl").contains_key(roku));
    let [(None, reason)] = dropped_of(&dropped, &format!("{HTTP} {roku}"))[..] else {
        panic!("{dropped:#?}")
    };
    assert!(reason.contains("does not match its example"), "{reason}");
}

#[test]
fn a_file_without_upnp_fingerprints_fails_the_build() {
    let start = HTTP_XML
        .find("  <fingerprint pattern=\"(?i)^Linux UPnP")
        .unwrap();
    let end = HTTP_XML.rfind("</fingerprints>").unwrap();
    let none = format!("{}{}", &HTTP_XML[..start], &HTTP_XML[end..]);
    let catalog = repo().load();
    let error = convert(
        &catalog,
        &inputs_with_http(SSH_XML, DHCP_XML, MDNS_XML, &none, REGEXES_YAML),
    )
    .unwrap_err();
    assert_eq!(
        format!("{error:#}"),
        r#"recog xml/http_servers.xml has no fingerprint whose pattern has "UPnP""#
    );
}

/// Builds the repository, returning the error of the build.
fn build_error(repo: &Repo, inputs: &Inputs) -> String {
    let catalog = repo.load();
    let conversion = convert(&catalog, inputs).unwrap();
    let error = build(
        &catalog,
        conversion,
        Version::UNTAGGED,
        Timestamp::from_second(BUILT_AT).unwrap(),
        None,
    )
    .unwrap_err();
    format!("{error:#}")
}

#[test]
fn ssdp_rules_that_match_one_example_must_agree_at_each_grade() {
    let evidence = json!([{"kind": "document", "url": "https://example.com/upnp"}]);
    // A hand-written rule that says otherwise at the same grade.
    let windows = json!({"id": "ssdp-axis-windows", "pattern": "-axis", "result": {"os_family": "windows"},
        "grade": "medium", "evidence": evidence});
    let repo = repo();
    repo.table("ssdp", std::slice::from_ref(&windows));
    let error = build_error(&repo, &default_inputs());
    let camera = "Linux/4.9.94-axis5, UPnP/1.0, Portable SDK for UPnP devices/1.6.22";
    // The example of the camera's fingerprint, and the same text as an
    // example of the Linux UPnP SDK's, are each checked.
    for pattern in [
        r"^Linux/(\S+\-axis[^,]+), UPnP/[\d\.]+, Portable SDK for UPnP devices/(\S+)$",
        r"^Linux/(\S+), UPnP/[\d\.]+, Portable SDK for UPnP devices/(\S+)$",
    ] {
        let place = format!("sources/recog rule {:?}: ", format!("{HTTP} {pattern}"));
        let message = format!(
            "{place}the ssdp.jsonl rules that match its example {camera:?} give `os_family` \"linux\" from recog-ssdp-"
        );
        assert!(error.contains(&message), "{message}\n{error}");
    }
    assert!(
        error.contains(r#"and "windows" from ssdp-axis-windows, all at grade medium"#),
        "{error}"
    );
    assert!(error.starts_with("2 problem(s) found"), "{error}");

    // At another grade the two do not meet: the higher one wins.
    let mut low = windows;
    low["grade"] = json!("low");
    repo.table("ssdp", &[low]);
    let (pack, _) = built(&repo, &default_inputs());
    assert!(
        rows(&pack, "ssdp.jsonl")
            .iter()
            .any(|row| row["id"] == "ssdp-axis-windows")
    );
}
