# Pack, table and source format

What a classification pack holds, and what the files under `tables/` and
`sources/` hold that it is built from. This is pack format 3.

The build in `build/` is the authority on what is refused. A refusal
names the file and line where there is one, as for a row of a table.
Otherwise it names what it is about:

- a rule converted from a source: the source and its name for the rule
- an OS version a source rule adds to `normalize.jsonl`: the version and
  its OS name
- an end of support row made from a source: the source, the OS name and
  the version
- a missing `os_family` row: `normalize.jsonl`
- anything under `sources/`, or a missing or unknown file: the file or
  directory
- a pack over the size limit: its size and the limit

A `?` after a cell's name means that the cell may be left out. `null` is
not a way to leave one out. A cell this document does not list is refused.

Below, text that is "not empty" has at least one character, and text that
is "not blank" has at least one that is not whitespace.

## Names, versions and signatures

- The pack is `device-catalog-<version>.tar.zst`, and its signature is
  `device-catalog-<version>.tar.zst.sig`.
- A version is `YYYYMMDD.N`: a calendar date, and a number from 0 to
  65535 without leading zeros. Versions are ordered by the date as a
  number, then by `N` as a number, so `20261218.10` is newer than
  `20261218.9`.
- A build without a tag has the version `00000000.0` and is never
  released.
- A signature is Ed25519 (RFC 8032) over the bytes of the pack file as
  they are. The `.sig` file is the standard base64 of the 64-byte
  signature, with at most one newline after it.
- Neither the pack file nor the sum of the files in it may be over
  64 MiB.

## The pack

A zstd-compressed tar archive. Every file below is always there. A
`.jsonl` file has one JSON object to a line, and is empty when it has no
rows.

### Values

- `device_type`: `workstation`, `server`, `mobile`, `printer`, `network`,
  `iot`, `media`, `voip`
- `os_family`: `windows`, `macos`, `ios`, `android`, `linux`, `bsd`,
  `chromeos`, `embedded`
- `role`: `domain_controller`, `dns_server`, `dhcp_server`, `printer`,
  `iot_candidate`
- `grade`, how far a rule's result can be trusted: `high`, `medium`,
  `low`
- A product has the form `vendor:product`, as in `openbsd:openssh`. It has
  exactly one colon, and the part on either side of it is not empty and
  has no whitespace around it.
- `result` is
  `{ device_type?, os_family?, os_name?, os_version?, vendor? }`, with at
  least one cell. The names in it must be in `normalize.jsonl`:
  - `os_name` and `vendor` have a row of their own kind.
  - `os_family` beside an `os_name` is that name's family.
  - `os_version` needs an `os_name`, and has a row under that name.

### Rules

A rule is a row with an `id`, which is not blank and which no other rule
of the pack has, whatever its file, nor a row of
[`eol.jsonl`](#eoljsonl), [`host_os.jsonl`](#host_osjsonl) or
[`host_vendor.jsonl`](#host_vendorjsonl). An `id` stays with its rule from
one version to the next, because `changes.json` tells rules apart by it.
Rules are written in `id` order.

An optional condition that is not there is not compared. Regular
expressions are those of the Rust `regex` crate with its default settings,
and match anywhere in the text unless anchored. An empty one is refused.

#### `oui.jsonl`

A MAC address prefix and the vendor it belongs to.

- `id`
- `prefix`: `bits`/4 lowercase hexadecimal digits without separators
- `bits`: 24, 28 or 36
- `vendor`: a `vendor` of `normalize.jsonl`
- `grade`

#### `dhcp.jsonl`

A DHCP client fingerprint.

- `id`
- `param_req_list`: option 55, as a list of option numbers from 0 to 255
  in the order sent; not empty
- `class_id?`: a regular expression for option 60
- `client_id_type?`: the type of option 61, 0 to 255
- `client_arch?`: option 93, as a list of numbers from 0 to 65535; not
  empty
- `ip_ttl?`: the initial TTL, 64, 128 or 255
- `result`, `grade`

#### `dhcp_vendor_class.jsonl`

- `id`
- `pattern`: a regular expression for DHCP option 60
- `result`, `grade`

#### `mdns.jsonl`

At least one of `service` and `txt_key` is there.

- `id`
- `service?`: a [service name](#service-names)
- `txt_key?`: the key of a TXT record; not empty
- `pattern?`: a regular expression for the value of `txt_key`. There
  exactly when `txt_key` is.
- `result`, `grade`

#### `syn.jsonl`

A fingerprint of a TCP SYN.

- `id`
- `ttl`: the initial TTL, 64, 128 or 255
- `df`: whether the Don't Fragment bit is set
- `window`: the window size, 0 to 65535
- `window_scale?`: the value of that TCP option, 0 to 255
- `mss?`: the value of that TCP option, 0 to 65535
- `options`: the TCP option kinds, from 0 to 255, in the order sent; empty
  when there are none
- `result`, `grade`

#### `ssh.jsonl`

At least one of `result` and `product` is there. `result` may have no
cell when `product` is there.

- `id`
- `pattern`: a regular expression for the SSH banner without its leading
  `SSH-<version>-`
- `result?`
- `product?`: a `product` of `normalize.jsonl`
- `version_group?`: the number of the capture group of `pattern` that
  holds the product's version, from 1 to the last group `pattern` has. 0,
  which stands for the whole match, is refused. Only with `product`.
- `grade`

#### `ssdp.jsonl`

- `id`
- `pattern`: a regular expression for the SSDP `SERVER` text
- `result`, `grade`

REview takes every rule whose pattern matches, and for each cell the value
of the highest grade; a cell given two values at that grade is left empty.
So the rules that match one text must not give a cell two values at one
grade. The build checks this on every example a source gives for a rule of
this file, against every rule of the file, hand-written ones included, and
fails when it does not hold. The examples are those of the fingerprints
[`recog`](#recog-dhcp_vendor_classjsonl-mdnsjsonl-sshjsonl-and-ssdpjsonl)
takes from `xml/http_servers.xml`.

#### `ua_map.jsonl`

What a family that ua-parser gives for a user agent means.

- `id`
- `field`: `os` or `device`, the ua-parser result `family` is read from
- `family`: the family, exactly as ua-parser writes it; not empty
- `os_major?`: the `major` ua-parser gives the operating system of the same
  user agent, compared as text; not empty. Only when `field` is `os`.
- `os_minor?`: the `minor` it gives there, compared as text. An empty one
  matches only when ua-parser gives no `minor`. Only with `os_major`.
- `result`, `grade`

A cell that is left out is not compared, so a row with neither matches
every version of the family. An `os_minor` that is empty is not one that is
left out, and the pack keeps the two apart. ua-parser gives every Windows
the family `Windows`, and tells them apart by `major` and `minor`.

A browser writes the version of Windows NT, which a client and a server of
one time share: Windows 7 and Windows Server 2008 R2 both send
`Windows NT 6.1`. The rows of `tables/ua_map.jsonl` give the client's name
for it, so a Windows Server is given the name of the client of its time.
Windows 10 and 11, and the servers of their time, all send
`Windows NT 10.0`, which gives the family alone.

A row must be one a user agent of `tables/ua_samples.jsonl` shows matching;
see [`ua_samples.jsonl`](#ua_samplesjsonl).

#### `roles.jsonl`

A role, and the conditions for it. At least one condition is there, and
all that are there must hold. A condition that is a list is not empty.

- `id`
- `role`
- `all_services?`: a list of `{ port, proto }`, all of which the device
  offers; `port` is 1 to 65535, and `proto` is `tcp` or `udp`
- `any_service?`: a list of the same form, one of which the device offers
- `any_mdns_service?`: a list of [service names](#service-names), one of
  which the device announces
- `dhcp_server?`: whether the device acts as a DHCP server
- `dhcp_vendor_class?`: a regular expression for DHCP option 60
- `grade`

#### Service names

A service name is a DNS-SD service type as REview compares it:
`_<name>._tcp` or `_<name>._udp`, all in lowercase, without the domain
(`.local`) or a trailing dot, as in `_ipp._tcp`. `<name>` is lowercase
letters, digits and hyphens, has at least one letter, and neither starts
nor ends with a hyphen nor has two in a row (RFC 6335, section 5.1). A name
of another form would never match, so it is refused.

### Other files

#### `normalize.jsonl`

The names the rules may use: the rows of `tables/normalize.jsonl`, then
the OS versions the source rules give that the table does not have under
their OS name, one row each, in OS name and version order. A version the
table has, or another source rule already added, is not added again.

- `kind`: `os_family`, `os_name`, `os_version`, `vendor` or `product`
- `value`: the name; not empty, and without whitespace around it. On an
  `os_family` row it is a value of `os_family`, and on a `product` row it
  has the form of a product. No two rows of a kind have the same one,
  except that two OS names may each have a version of the same name.
- `family?`: the `os_family` of an OS name. There exactly on an `os_name`
  row.
- `os_name?`: the OS name a version belongs to, which has a row of its
  own. There exactly on an `os_version` row.
- `display?`: the name to show; not blank. Always there on an `os_family`
  row.

Each value of `os_family` has exactly one `os_family` row.

#### `products.jsonl`

How a source's product names map to products. No two rows have the same
`source` and `name`.

- `source`: the name of a source in `sources/`
- `name`: the product's name in that source; not blank. For `recog` it is
  the fingerprint's fixed `service.vendor`, a colon and its fixed
  `service.product`, as in `OpenBSD:OpenSSH`, because Recog gives products
  of different companies one name, such as `SSH`; without a
  `service.vendor` it is the `service.product` alone. For `uap-core` it is
  the user agent family exactly as ua-parser gives it, as in
  `Chrome Mobile`.
- `product`: a `product` of `normalize.jsonl`

A uap-core row's `name` must be a family a user agent of
`tables/ua_samples.jsonl` shows ua-parser giving; see
[`ua_samples.jsonl`](#ua_samplesjsonl).

#### `eol.jsonl`

The day standard security support of an operating system, or of one version
of it, ends: the rows of `tables/eol.jsonl`, and those made of the releases
of [`endoflife-date`](#endoflife-date-eoljsonl). Rows are written in `id`
order.

- `id`: as a [rule](#rules) has one: not blank, and no rule of the pack and
  no other row of this file, `host_os.jsonl` or `host_vendor.jsonl` has the
  same one. It stays with its row from one version of the pack to the next.
- `os_name`: an `os_name` of `normalize.jsonl`
- `os_version?`: a version under that name in the pack's `normalize.jsonl`,
  so it may be one only a source rule adds. Without it, the row is for
  every version of the name, and is refused when a row for one of those
  versions has another `eol`.
- `eol`: the day standard security support ends (`YYYY-MM-DD`, a calendar
  date). Where editions have different days, it is the latest of them. Paid
  extended support does not count. The long-term servicing releases of
  Windows 10 and 11 are versions of their own, such as `21H2 LTSC` and
  `21H2 IoT LTSC`, and their days are not in that of `21H2`.

No two rows have the same `os_name` and `os_version`, and an `os_name` has
at most one row without an `os_version`.

A reader that has a name and a version looks for the row with both first,
and for the name's row without an `os_version` only when there is none. One
that has a name alone looks for the row without an `os_version`. When there
is no such row, the pack does not say when support ends.

#### `host_os.jsonl`

The OS name and version that what a host reports of its own operating system
stands for: the rows of `tables/host_os.jsonl`, in `id` order. An enrolled
Windows host reports its product name, such as `Windows 10 Pro`, its build,
such as `19045.4170`, and its `EditionID`, and a Linux host the `NAME` and
`VERSION_ID` of its os-release.

- `id`: as in [`eol.jsonl`](#eoljsonl)
- `os_family`: `windows` or `linux`. The row matches hosts of that family
  alone.
- `name`: not blank. For Windows, what the product name starts with. For
  Linux, the whole `NAME`.
- `build?`: only for Windows, a number from 0 to 4294967295. It is the part
  of the host's build before its first dot.
- `editions?`: only for Windows, a list of `EditionID`s, not empty and none
  blank. The host's is one of them.
- `version_parts?`: only for Linux, a number from 1. The version is the
  first so many parts of `VERSION_ID`, split at its dots, or all of them
  when it has fewer.
- `os_name`: an `os_name` of `normalize.jsonl` whose family is `os_family`
- `os_version?`: only for Windows, a version under that name in the pack's
  `normalize.jsonl`. Without it, the row gives the name alone.

A reader reads the rows this way:

- Every text is compared without regard to case and to whitespace around it.
  A cell that is left out is not compared. A row with a cell the host does
  not report does not match.
- When several rows match, one with `editions` goes first, then the one with
  the longer `name`, then one with a `build`.
- For Linux, a version that `normalize.jsonl` does not have under the
  `os_name`, or a row without `version_parts`, gives the name alone.

No two rows have the same `os_family`, `name` and `build`, one without a
`build` being the same as another without one, when neither has `editions` or
both have one edition in common. The names, builds and editions are compared
as above.

A reader refuses the whole pack for a row that breaks any of the above. It
would take the following, and give hosts a wrong name or version by it, so
`check` alone keeps them out:

- A row with `editions` and no `build`. It goes before every other row, so
  hosts of every build would be given its one version.
- A row whose `name` is the start of a longer OS name of Windows in
  `normalize.jsonl`, other than the row's own `os_name`, unless builds tell
  the two apart. `Windows Server 2012` is also how
  `Windows Server 2012 R2 Standard` starts, so without them such a host is
  given the shorter name. The row must have a `build`, the table must have a
  row with a `build` whose `name` and `os_name` are both the longer name, and
  no row of the longer name has the same `build`.

#### `host_vendor.jsonl`

The vendor that the manufacturer text of a host's SMBIOS stands for: the rows
of `tables/host_vendor.jsonl`, in `id` order.

- `id`: as in [`eol.jsonl`](#eoljsonl)
- `match`: the whole text, as in `Dell Inc.`; not blank. It is compared
  without regard to case and to whitespace around it, and no two rows have
  the same one. A text with anything more does not match.
- `vendor`: a `vendor` of `normalize.jsonl`

#### `ua/regexes.json`

The content of uap-core's `regexes.yaml` as JSON: an object whose
`user_agent_parsers`, `os_parsers` and `device_parsers` are lists of
parsers, in uap-core's order, each an object with the parser's cells. The
lists are empty while `uap-core` is not in `sources/`.

The file is read with the Rust `ua-parser` crate 0.2, as its `Regexes`.
A parser that crate cannot build an extractor of is left out and listed in
the dropped list, and the build fails unless the crate makes an extractor
of the whole file.

#### `NOTICE`

The copyright notice and license text of every source.

#### `manifest.json`

- `format`: 3
- `version`: the pack's version
- `built_at`: the committer time of the commit the pack was built from, in
  RFC 3339 and UTC
- `sources`: each source's `name`, `version`, `license` and `url`. A
  source whose copies are committed here, `ieee-ra` or `endoflife-date`,
  also has `files`, a list of `{ name, sha256 }`, and its `version` is the
  date the copies were fetched.
- `files`: the SHA-256 digest of every file in the pack but
  `manifest.json`, by path

#### `changes.json`

What differs from the previous pack.

- `previous_version`: that pack's version, or `null` when there is none
- `rules`: the `id`s `added`, `changed` and `removed`, of the rules and of
  the rows of `eol.jsonl`, `host_os.jsonl` and `host_vendor.jsonl` alike.
  Without a previous pack every one is added.
- `sources`: a `{ name, from, to }` for each source whose version differs.
  `from` is `null` for a new source, and `to` for one that is gone.

The previous pack is the highest release below the version being built.
For a build without a tag it is the highest release. It may be of format 1,
2 or 3, and a pack of any other format is refused. Rows are compared by their
cells, so a rule that is the same in both formats is not changed.

### Formats 1 and 2

Format 3 adds the files `host_os.jsonl` and `host_vendor.jsonl`, which are
always there. Every other file and cell is as in format 2. A reader of
format 2 alone refuses a pack of format 3.

Format 2 adds the `os_major` and `os_minor` cells of `ua_map.jsonl` and the
rows of `eol.jsonl`, which was always empty in format 1. Everything else is
as it was. A reader of format 1 alone refuses cells it does not know, so it
cannot read a pack of format 2.

## The same input gives the same bytes

Two builds of the same commit, version and previous pack, with the
sources at the same versions, give the same bytes.

- Archive entries are in name order, dated `built_at`, and owned by
  user and group 0.
- The zstd level is 19. `Cargo.lock` pins the zstd library, and
  `rust-toolchain.toml` the compiler.

## `tables/`: what people write

The tables are `dhcp.jsonl`, `syn.jsonl`, `ssdp.jsonl`, `mdns.jsonl`,
`roles.jsonl`, `ua_map.jsonl`, `normalize.jsonl`, `products.jsonl`,
`eol.jsonl`, `host_os.jsonl` and `host_vendor.jsonl`, each with the rows of
the pack file of the same name, and the mapping tables `vendor_map.jsonl`,
`os_map.jsonl`, `device_type_map.jsonl` and `eol_map.jsonl` and the samples
`ua_samples.jsonl`, which are not put in the pack. The other rule files
come from sources alone. All sixteen are always there, with no blank lines
and no other files beside them. A file or directory whose name starts with
a dot is the exception: it is ignored, and never put in the pack, so it
cannot be a table.

Rows of the first six are rules. They, and the rows of `eol.jsonl`,
`host_os.jsonl` and `host_vendor.jsonl`, also say why they hold.

- `evidence`: a list with at least one entry. It is not put in the pack.
  An entry is one of:
  - `{ "kind": "capture", "date", "device" }`: a capture, with the day it
    was taken (`YYYY-MM-DD`, a calendar date) and the device, including
    the system it ran; `device` is not blank
  - `{ "kind": "source_rule", "source", "rule" }`: a rule of a source in
    `sources/`, by the name the source gives it; `rule` is not blank. The
    name of a rule of each source is given under
    [How the sources become rules](#how-the-sources-become-rules).
  - `{ "kind": "document", "url" }`: a public specification, registry or
    manufacturer's document, by its address, which starts with `https://`,
    has at least one character after it, and has no whitespace, as in
    `https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search=ipp`.
    Only facts are taken from one, such as what a service name or a text
    means. The tables and values of other fingerprint databases are not
    evidence.

For example, with the line broken here to fit:

```json
{"id": "dhcp-example", "param_req_list": [1, 3, 6],
 "result": {"os_family": "linux"}, "grade": "low",
 "evidence": [{"kind": "capture", "date": "2026-12-18",
               "device": "lab VM, Example Linux 1.0"}]}
```

A regular expression here that does not compile is an error.

`check` reads no source rules, so it does not refuse a row of `eol.jsonl` or
`host_os.jsonl` for an `os_version` that `tables/normalize.jsonl` does not
have. `build` does, when no source rule adds the version either. Nor does
`check` make the rows of `eol.jsonl` that come from a source, so only `build`
refuses a row without an `os_version` that differs from one of those.

### Adding rows on what hosts report

When a new version of Windows 10 or 11 comes out, add it to
`normalize.jsonl` and a row with its build to `host_os.jsonl`, and, when it
has a long-term servicing release, the `LTSC` version, and the `IoT LTSC` one
where the days of the two differ, with a row each for their editions. A
release once called LTSB is `LTSC` too. The row of each of the two names
without a `build` and `editions` keeps the name of a host whose build has no
row yet.

Take build numbers and editions from Microsoft's documents, and the `NAME` of
a Linux distribution from its own documents or release package. For
`host_vendor.jsonl`, the evidence shows the whole text as the firmware gives
it, in a document of the manufacturer or of Microsoft. A benchmark report
that the manufacturer ran on its own machine and published, such as one of
SPEC, is a document of the manufacturer; what a user posts on a support
forum, such as Microsoft Q&A, is not one of Microsoft or of the manufacturer.
A text without such evidence is not added, and neither is a placeholder such
as `To Be Filled By O.E.M.` nor a text that names a virtualization product
alone, such as `VMware, Inc.` or `QEMU`.

### Adding captured DHCP and SYN rules

Group observations by the cells the reader must match: the exact ordered
`param_req_list` for DHCP, and `ttl`, `df`, `window` and ordered `options`
for SYN. Round an observed TTL up to the smallest of 64, 128 and 255
that is at least that value. Message type, TCP flags and client version
are not matching cells. Make one row per fingerprint, including each
fingerprint an OS emits; omit DHCP observations without option 55.

Use optional conditions only to separate different OSes sharing those
cells. An optional condition must be present in the observation to match;
an absent packet option is not zero. In particular, omit `mss` and
`window_scale` unless needed: MTU and device memory can change them.
`class_id` matches a substring; use `^…$` for the whole value. All matching
rows contribute candidates; a more detailed row does not take precedence.
Check all of them together for incorrect results and equal-grade conflicts.
Different input kinds agreeing on a value raise its grade one step.

Emit OS cells alone: a VM capture does not establish `device_type` or
`vendor`. When multiple OSes or versions of one family share a fingerprint,
emit only `os_family`. Emit `os_name` only when exactly one captured OS
version has that fingerprint, no untested version of the same family
prevents that conclusion, and the fingerprint is not a shared component's
default (Linux kernel, NetworkManager, systemd-networkd or dhcpcd, for
example). Assess untested and wholly excluded versions separately for
DHCP and SYN; never use excluded observations. Emit `os_version` only with
`os_name`, and only if another captured version of that name has a different
fingerprint. If different families share a fingerprint, separate them with
optional conditions; if that is impossible, omit the row and explain why
in the pull request.

Start at `medium`, or `low` when an uncaptured family plausibly shares the
fingerprint. Linux kernel SYN defaults also occur on Android, ChromeOS and
embedded devices; macOS shares network code with iOS. Do not use `high`
for the first captured rules.

Keep the `id` independent of the inferred OS, so later captures can change
the result without changing the rule's identity. Include every contributing
capture's date, device, OS edition and version/build in `evidence`, which
is omitted from the pack. Use existing normalized names; for a captured
rule, add missing names and versions to `normalize.jsonl` only when its
result uses them. Names
omit editions and versions (except Windows names such as `Windows 11` and
`Windows Server 2025`); FreeBSD belongs to `bsd`.

### The mapping tables

They say what the names a source writes are in the vocabulary and the
names of the pack. A name a mapping table gives must be in
`normalize.jsonl`, of the kind it is used as. A row's `source` is the name
of a source in `sources/`, and the text cells a row is looked up by are
not empty and have no whitespace around them.

#### `vendor_map.jsonl`

A company name of a source, and the vendor it is. No two rows have the
same `source` and `name`. One company has one vendor name whichever source
writes it, and however it writes it: `Apple, Inc.` of `ieee-ra` and
`Apple` of `recog` are both `Apple`.

- `source`
- `name`: the name as the source writes it, without whitespace around it:
  an IEEE organization name, or a Recog `hw.vendor`
- `vendor`: a `vendor` of `normalize.jsonl`

#### `os_map.jsonl`

What an operating system Recog describes is. Recog names one with three
params, and they are read together: it writes Ubuntu and Debian in
`os.vendor` alone, and gives Android and Chrome OS the `os.family`
`Linux`. A row matches a fingerprint whose fixed values of those three are
exactly the row's, a cell left out matching a param that is not there. No
two rows match the same three.

- `source`
- `os.vendor?`, `os.family?`, `os.product?`: at least one of the last two
- `os_family`
- `os_name?`: an `os_name` of `normalize.jsonl` whose family is
  `os_family`

#### `device_type_map.jsonl`

A kind of device a source names, and the `device_type` it is. No two rows
have the same `source` and `name`.

- `source`
- `name`: a Recog `hw.device` or `os.device`
- `device_type`

#### `eol_map.jsonl`

Which OS name, and which versions of it, the releases of a product of
endoflife.date are. No two rows have the same `source`, `product` and
`release`.

- `source`
- `product`: a product the build takes, by the name endoflife.date gives
  it: `almalinux`, `amazon-linux`, `debian`, `freebsd`, `macos`,
  `oracle-linux`, `rhel`, `rocky-linux`, `sles`, `ubuntu`, `windows` or
  `windows-server`
- `release`: a regular expression for the whole name of a release; not
  empty. It has at most one capture group, which holds the version. Without
  one, the release is the OS name as a whole.
- `os_name?`: an `os_name` of `normalize.jsonl`. Without it the releases
  are not taken: they give no row and are not in the dropped list.
- `minor_versions?`: whether a release is also every version that has a dot
  and more after its version, as `10` of Debian is `10.0` and `10.2`. Only
  with a capture group.
- `version_suffix?`: what is put after the version the capture group finds,
  as it is, with the space before it: with a space and `LTSC`, the release of
  `21h2` is the version `21H2 LTSC`. Not blank. Only with a capture group,
  and not with `minor_versions`.

The first row, in the table's order, whose `release` matches a release is
the one for it. So the rows for the long-term servicing releases of Windows
10 and 11, whose names end in `-lts`, come before the row for the others. A
row for the editions and service packs of a version is written so that it
also matches ones to come.

#### `ua_samples.jsonl`

User agents, each with the families ua-parser gives for it with the
pinned uap-core. A family that is left out is not compared, and the sample
does not show it.

- `user_agent`: the user agent; not empty
- `families`: `{ user_agent?, os?, device? }`, at least one, none empty:
  the family of the browser, the operating system and the device

The build reads the pack's `ua/regexes.json` with the Rust `ua-parser`
crate 0.2 and fails when it gives a sample another family, or when the
`family` of a `ua_map.jsonl` row, by its `field`, or the `name` of a
`uap-core` row of `products.jsonl`, as a browser family, is not one a
sample shows it giving. For a `ua_map.jsonl` row with an `os_major`, one
sample must show its `family` as the operating system and ua-parser must
give that same sample a `major` and a `minor` the row's `os_major` and
`os_minor` match. That is how those names and versions are known to be ones
ua-parser gives: a row with a wrong one would match nothing, and nobody
would notice.

## `sources/`: what the pack takes from others

A source is a directory, `sources/<name>/`. Beside the sources there is
only `sources/README.md`. A source has these files and no others:

- `source.json`:
  - `name`: the name of the directory. It is in every pack, so it does
    not change.
  - `url`: the address the source is fetched from. It starts with
    `https://` and has no whitespace.
  - `version`: the pinned version, either a full commit hash, which is 40
    lowercase hexadecimal digits, or a calendar date (`YYYY-MM-DD`). With
    `files` it is the date the copies were fetched.
  - `license`: the name of the license; not blank
  - `license_url`: the address of the license's original text, in the same
    form as `url`
  - `files?`: only for a source whose copies are committed, a list of
    `{ name, sha256 }` with every file under `files/`, each once; not
    empty. `name` does not start with a dot and has no `/` or `\`.
    `sha256` is in lowercase hexadecimal digits.
- `NOTICE`: the copyright notice; not blank
- `LICENSE`: the text of the license; not blank. Where the publisher
  states no terms, it says so.
- `files/`: the committed copies, only for a source with `files`. The build
  refuses one whose SHA-256 differs from `source.json`.

`NOTICE`, `LICENSE` and `source.json` are UTF-8. A file or directory whose
name starts with a dot is ignored anywhere under `sources/`, and never put
in the pack.

Which sources are taken, and how:

- Only sources under a permissive license (BSD, MIT, Apache) or in the
  public domain are taken. Sources under the GPL, LGPL or ODbL, paid
  sources and sources for non-commercial use are not. The IEEE registry
  is the one exception: the IEEE site states no terms of use for it, and
  its `license` and `LICENSE` say so (aicers/taco RFC 0052, section 2.2).
- The original files are not committed. The build fetches them at the
  pinned version. The exceptions are the IEEE registry and endoflife.date,
  whose addresses give the latest version alone: copies of what the build
  reads of them are committed.

The sources, whose names the packs' readers use and which do not change:

- `endoflife-date`: the products `almalinux`, `amazon-linux`, `debian`,
  `freebsd`, `macos`, `oracle-linux`, `rhel`, `rocky-linux`, `sles`,
  `ubuntu`, `windows` and `windows-server` of the API of
  `https://endoflife.date/`, pinned as committed copies. MIT.
- `ieee-ra`: the MA-L, MA-M and MA-S lists of
  `https://standards-oui.ieee.org/`, pinned as committed copies. No terms
  of use are stated.
- `recog`: `xml/dhcp_vendor_class.xml`, `xml/mdns_device-info_txt.xml`,
  `xml/ssh_banners.xml` and `xml/http_servers.xml` of
  `https://github.com/rapid7/recog`, pinned to a commit. BSD-2-Clause.
- `uap-core`: `regexes.yaml` of `https://github.com/ua-parser/uap-core`,
  pinned to a commit. Apache-2.0.

A source pinned to a commit is fetched with `git` from its `url`, which
checks every object against its hash, so a file read at the commit is the
file the commit holds. The repositories are kept, bare, in the directory
`build` and `update` take as `--cache`, `target/sources` by default, and a
commit already there is not fetched again. The build has no converter for
any other source, and takes nothing from one but its notice.

### The IEEE copies

`sources/ieee-ra/files/` holds one copy of each list: `oui.csv` (MA-L,
24-bit prefixes), `mam.csv` (MA-M, 28-bit) and `oui36.csv` (MA-S, 36-bit),
named as IEEE names the lists. A copy is CSV as RFC 4180 writes it, with
line feeds:

- the header `Assignment,Organization Name`
- one row for each prefix and organization name IEEE lists, in prefix and
  then name order, each once: the prefix as IEEE writes it, 6, 7 or 9
  uppercase hexadecimal digits, and the name without whitespace around
  it. IEEE's other cells, the registry and the address, are left out.
- a cell in double quotes only when it has a comma, a double quote, a line
  break or whitespace around it, or is empty, a double quote in it doubled

The build reads the copies alone and never connects to IEEE. A copy that
is not in this form stops the build.

### The endoflife.date copies

`sources/endoflife-date/files/` holds one copy of each product,
`<product>.jsonl`. It is JSON Lines, with no spaces between the cells and
one row for each release, in the order of the bytes of `release`, each
once:

- `release`: the name of the release in the API, as in `10-21h2-e-lts`;
  not empty, and without whitespace
- `eol?`: the day its security support ends, which is `eolFrom` in the API
  (`YYYY-MM-DD`). Not there where the API gives no day.

Nothing else of the API is copied: neither its texts and links, nor the days
active support (`eoasFrom`) and extended support (`eoesFrom`) end. The build
reads the copies alone and never connects to endoflife.date. A copy that is
not in this form stops the build.

## How the sources become rules

Every source:

- A rule's `id` does not depend on the order of the source's rules, or on
  the rules added beside it, so it stays the same from one version of the
  source to the next while the rule itself does.
- A name the source writes becomes a name of the pack through a mapping
  table. A name no table maps is left out: the cell it would fill stays
  empty, and the dropped list says so. A rule left with nothing to give is
  left out, and the dropped list says so.
- Only values the source fixes are taken. A value the source takes from a
  capture group, or fills in from other values, as in `{hw.model}`, is
  taken to be not there. Where it is the value a cell would come from,
  the cell stays empty, and the dropped list says so.

### `ieee-ra`: `oui.jsonl`

- A prefix gives one rule with its `prefix` in lowercase, `bits` from its
  list and `grade` `medium`. Its `id` is `oui-` and the lowercase prefix,
  so a company that is renamed or changes hands changes the rule and not
  its `id`.
- `vendor` is what `vendor_map.jsonl` maps the organization name to. A
  prefix of `Private` or `IEEE Registration Authority` names no
  manufacturer and gives no rule; neither does one whose name no row maps.
- A prefix IEEE lists under more than one name gives a rule only when
  every name maps to the same vendor.
- A rule's name is its list and its prefix as IEEE writes them, as in
  `MA-L 286FB9`.

### `endoflife-date`: `eol.jsonl`

- `eol_map.jsonl` says which OS name and versions a release is. Its
  versions are those the pack's `normalize.jsonl` has under that name, the
  ones the source rules add included, compared without regard to the case of
  letters. A release none of them is gives no row.
- The releases that are one name and version, such as the editions of `21H2`
  of `Windows 10`, give one row. Its `eol` is the latest of their days,
  because the edition of a device is not known. When one of them has no day,
  there is no row.
- A long-term servicing release of Windows 10 or 11, whose name ends in
  `-lts`, is not one of the editions of its version but a version of its own,
  `21H2 LTSC` or `21H2 IoT LTSC`, which a host's edition tells apart. One
  that is new in the source leaves the day of `21H2` as it is, and is listed
  while `normalize.jsonl` does not have its version. `10-1507-iot` is no such
  release, so it is `1507`.
- `12.0` and `15.0` of `sles` are the versions `12` and `15`, as os-release
  writes the first releases of the two. The releases of the Amazon Linux AMI,
  such as `2018.03`, are not taken.
- The day is the one standard security support ends. For Debian that is the
  end of LTS. Windows ESU, Ubuntu ESM and Debian ELTS, which the API gives
  as extended support, are not in it.
- A row's `id` is `endoflife-date-`, the OS name in lowercase with hyphens
  for its spaces, and, for a version, a slash and the version, as in
  `endoflife-date-windows-10/21H2`. A new day changes the row and not its
  `id`.
- A row of `tables/eol.jsonl` with the same `os_name` and `os_version`, or
  the same `os_name` and no `os_version` in either, takes the place of the
  one from the source.
- The name of a release, as the dropped list and a `source_rule` evidence
  give it, is its product and its name, as in `windows 10-21h2-e-lts`.

### `recog`: `dhcp_vendor_class.jsonl`, `mdns.jsonl`, `ssh.jsonl` and `ssdp.jsonl`

A fingerprint of `xml/dhcp_vendor_class.xml` gives a
`dhcp_vendor_class.jsonl` rule, one of `xml/mdns_device-info_txt.xml` an
`mdns.jsonl` rule, one of `xml/ssh_banners.xml` an `ssh.jsonl` rule, and
one of `xml/http_servers.xml` taken as below an `ssdp.jsonl` rule.

- A rule's name is the file and the fingerprint's pattern, as in
  `xml/ssh_banners.xml ^OpenSSH_([\w.]+)$`. Its `id` is
  `recog-dhcp-vendor-class-`, `recog-mdns-`, `recog-ssh-` or
  `recog-ssdp-` and the first 16 lowercase hexadecimal digits of the
  SHA-256 of that pattern. Two fingerprints of one file with the same
  pattern are both left out.
- `pattern` is the fingerprint's pattern, with its `flags` before it as
  inline flags: `REG_ICASE` as `(?i)` and `REG_MULTILINE` as `(?m)`. A
  fingerprint with any other flag is left out.
- `vendor` comes from `hw.vendor` alone, through `vendor_map.jsonl`:
  `os.vendor` and `service.vendor` do not name the device's maker.
- `device_type` comes from `hw.device`, or from `os.device` when there is
  no `hw.device`, through `device_type_map.jsonl`.
- `os_family` and `os_name` come from `os.vendor`, `os.family` and
  `os.product` together, through `os_map.jsonl`, when there is an
  `os.family` or an `os.product`. A fixed `os.version` of a rule that has
  an `os_name` is its `os_version`, and the pack's `normalize.jsonl` gets
  a row for it under that name; one of a rule without an `os_name` is left
  out.
- `grade` is `medium` for a rule that gives a `device_type`, an
  `os_family` or an `os_name`, or an SSH `product`, and `low` for one that
  gives a vendor alone. It is decided on what is left once the unmapped
  names are left out. Recog's own certainty is not used.
- Every example of the fingerprint must match the rule's pattern; a
  fingerprint whose rule misses one is left out. An example Recog keeps in
  a file of its own is not checked, and one in base64 is decoded first. An
  example of an SSH rule with a `version_group` must give the example's
  `service.version` in that group.

mDNS:

- Only fingerprints of the TXT keys `md`, `ty`, `model`, `mdl`, `usb_MDL`,
  `usb_MFG`, `mfg`, `manufacturer`, `product` and `am` are taken. A
  fingerprint of another key, such as `osxvers`, is left out.
- Recog matches the whole `key=value` string. The rule has the key as
  `txt_key`, no `service`, and a `pattern` that matches the value alone:
  the pattern without `<key>=` after its leading `^`. A pattern that does
  not start with `^`, inline flags around it, the key and `=` is left out.
  An example is matched without its `key=` too.

SSDP:

- `xml/http_servers.xml` holds the `Server` texts of HTTP servers. A UPnP
  device sends the same text as the `SERVER` of its SSDP messages, which
  has the form `<OS>/<version> UPnP/<version> <product>/<version>`. Only
  the fingerprints whose `pattern` has `UPnP`, with that case, are taken.
  The others are not rules of the pack and are not in the dropped list
  either.
  A file with none of them to take stops the build.
- `pattern` is matched against the whole `SERVER` text, as Recog's is
  against the `Server` text.
- `service.*` is not taken: it names the UPnP software, not the device. A
  fingerprint that fixes nothing else gives nothing and is left out.
- Every example of a taken fingerprint is checked against every rule of
  `ssdp.jsonl`, as that file's section says.
- The weekly update counts the file as changed only when a taken
  fingerprint is added, removed or changed in what the build reads of it:
  its pattern, flags, params and examples. A change to the other HTTP
  server fingerprints, to a description, or to the order of the
  fingerprints changes nothing.

SSH:

- `pattern` matches the banner without its leading `SSH-<version>-`, as
  Recog's does.
- `product` is what `products.jsonl` maps the fingerprint's
  `service.vendor` and `service.product`, written as given there, to.
  Recog uses one product name, such as `SSH`, for several companies,
  which the vendor tells apart.
- `version_group` is the capture group of `service.version`. A version the
  fingerprint fixes rather than captures gives none, and neither does a
  rule without a `product`.

### `uap-core`: `ua/regexes.json`

`regexes.yaml` becomes `ua/regexes.json` as it is, without the parsers the
Rust `ua-parser` crate 0.2 cannot build an extractor of. A parser's name
is its list and its `regex`, as in `os_parsers (Windows NT 10\.0)`; that
is also the `rule` of a `source_rule` evidence of uap-core.

### The dropped list

A source rule the pack does not take, or takes without a cell, does not
stop the build, and neither does a release that gives no end of support row.
It is listed in `dropped.jsonl`, which the build writes beside the pack and
which is not part of the pack, one row for each rule left out and one for
each cell left empty, in source, rule, field and reason order. A row is:

- `source`: the name of the source
- `rule`: the source's name for the rule, as given above for each source
- `field?`: the cell that was left empty: `vendor`, `device_type`,
  `os_family`, `os_version`, `product` or `version_group`. Not there when
  the whole rule was left out.
- `reason`

A source rule is listed when:

- its regular expression does not compile
- a name in it has no row in a mapping table or `products.jsonl`, which
  empties the cell
- the value a cell would come from is taken from a capture group or
  filled in from other values, which empties the cell
- it has a flag the build does not know, or two fingerprints of one file
  share its pattern
- an mDNS fingerprint is of a TXT key not taken, or its pattern does not
  start with its key
- an example of the fingerprint does not match the rule
- it gives a version with no `os_name` or no `product` to belong to, which
  empties `os_version` or `version_group`
- nothing is left for it to give
- its prefix names no manufacturer, or maps to more than one vendor
- for uap-core, ua-parser cannot build an extractor of the parser

A release of `endoflife-date` is listed, without a `field`, when:

- no row of `eol_map.jsonl` matches it, or the row that does finds no
  version in it
- its version is not one of the OS name in the pack's `normalize.jsonl`
- it, or another release of the same name and version, has no day
- a row of `tables/eol.jsonl` takes the place of its row. A release that is
  several versions is listed for each one this is so of, and may still give
  the rows of the others.

A source rule that breaks the format in any other way is an error in its
conversion, and stops the build.
