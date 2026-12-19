# Pack, table and source format

What a classification pack holds, and what the files under `tables/` and
`sources/` hold that it is built from. This is pack format 1.

The build in `build/` is the authority on what is refused. A refusal
names the file and line where there is one, as for a row of a table.
Otherwise it names what it is about:

- a rule converted from a source: the source and its name for the rule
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
of the pack has, whatever its file. An `id` stays with its rule from one
version to the next, because `changes.json` tells rules apart by it.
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
- `service?`: a service name; not empty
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

#### `ua_map.jsonl`

What a family that ua-parser gives for a user agent means.

- `id`
- `field`: `os` or `device`, the ua-parser result `family` is read from
- `family`: the family, exactly as ua-parser writes it; not empty
- `result`, `grade`

#### `roles.jsonl`

A role, and the conditions for it. At least one condition is there, and
all that are there must hold. A condition that is a list is not empty.

- `id`
- `role`
- `all_services?`: a list of `{ port, proto }`, all of which the device
  offers; `port` is 1 to 65535, and `proto` is `tcp` or `udp`
- `any_service?`: a list of the same form, one of which the device offers
- `any_mdns_service?`: a list of mDNS service names, none of them empty,
  one of which the device announces
- `dhcp_server?`: whether the device acts as a DHCP server
- `dhcp_vendor_class?`: a regular expression for DHCP option 60
- `grade`

### Other files

#### `normalize.jsonl`

The names the rules may use.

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
- `name`: the product's name in that source; not blank
- `product`: a `product` of `normalize.jsonl`

#### `eol.jsonl`

Reserved. Always empty.

#### `ua/regexes.json`

The content of uap-core's `regexes.yaml` as JSON: an object whose
`user_agent_parsers`, `os_parsers` and `device_parsers` are lists. The
lists are empty while no such source is in `sources/`.

#### `NOTICE`

The copyright notice and license text of every source.

#### `manifest.json`

- `format`: 1
- `version`: the pack's version
- `built_at`: the committer time of the commit the pack was built from, in
  RFC 3339 and UTC
- `sources`: each source's `name`, `version`, `license` and `url`. A
  source whose copies are committed here also has `files`, a list of
  `{ name, sha256 }`, and its `version` is the date the copies were
  fetched.
- `files`: the SHA-256 digest of every file in the pack but
  `manifest.json`, by path

#### `changes.json`

What differs from the previous pack.

- `previous_version`: that pack's version, or `null` when there is none
- `rules`: the `id`s `added`, `changed` and `removed`. Without a previous
  pack every rule is added.
- `sources`: a `{ name, from, to }` for each source whose version differs.
  `from` is `null` for a new source, and `to` for one that is gone.

The previous pack is the highest release below the version being built.
For a build without a tag it is the highest release.

## The same input gives the same bytes

Two builds of the same commit, version and previous pack, with the
sources at the same versions, give the same bytes.

- Archive entries are in name order, dated `built_at`, and owned by
  user and group 0.
- The zstd level is 19. `Cargo.lock` pins the zstd library, and
  `rust-toolchain.toml` the compiler.

## `tables/`: what people write

Each table has the rows of the pack file of the same name: `dhcp.jsonl`,
`syn.jsonl`, `ssdp.jsonl`, `mdns.jsonl`, `roles.jsonl`, `ua_map.jsonl`,
`normalize.jsonl`, `products.jsonl` and `eol.jsonl`. The other rule files
come from sources alone. All nine are always there, with no blank lines
and no other files beside them. A file or directory whose name starts
with a dot is the exception: it is ignored, and never put in the pack.

Rows of the first six are rules, and also say why they hold.

- `evidence`: a list with at least one entry. It is not put in the pack.
  An entry is one of:
  - `{ "kind": "capture", "date", "device" }`: a capture, with the day it
    was taken (`YYYY-MM-DD`, a calendar date) and the device, including
    the system it ran; `device` is not blank
  - `{ "kind": "source_rule", "source", "rule" }`: a rule of a source in
    `sources/`, by the name the source gives it; `rule` is not blank

For example, with the line broken here to fit:

```json
{"id": "dhcp-example", "param_req_list": [1, 3, 6],
 "result": {"os_family": "linux"}, "grade": "low",
 "evidence": [{"kind": "capture", "date": "2026-12-18",
               "device": "lab VM, Example Linux 1.0"}]}
```

A regular expression here that does not compile is an error.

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
  sources and sources for non-commercial use are not.
- The original files are not committed. The build fetches them at the
  pinned version. The one exception is the IEEE registry, whose past
  versions cannot be fetched again: its copies are committed.

### The dropped list

A source rule whose regular expression does not compile does not stop the
build. It is left out of the pack and listed in `dropped.jsonl`, which the
build writes beside the pack and which is not part of the pack. A row is:

- `source`: the name of the source
- `rule`: the source's name for the rule
- `field?`: the cell that was left empty. Not there when the whole rule
  was left out.
- `reason`

A source rule that breaks the format in any other way is an error in its
conversion, and stops the build.
