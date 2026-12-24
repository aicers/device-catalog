# device-catalog

Signed packs of device fingerprints and rules for inferring device type,
OS, vendor and role.

REview classifies the devices it observes with these packs. A pack
gathers the classification tables (MAC prefixes, DHCP, mDNS, TCP SYN,
SSDP, SSH banner and user-agent rules, role rules, OS end of support dates,
the names of the operating systems and manufacturers hosts report, and the
normalization table) into one versioned, Ed25519-signed file. The
repository holds the public sources it pins, the tables written here, and
the build that turns them into a pack.

The repository, the pack format and the release are specified in
aicers/taco RFC 0052 (`rfcs/0052-dai-classification-roles.md`),
section 4.2.

## Layout

- `sources/`: the public sources, each with its pinned version, notice and
  license: the IEEE MAC address registry (`ieee-ra`) and endoflife.date's
  end of support dates (`endoflife-date`), both as committed copies, Rapid7
  Recog (`recog`) and ua-parser's uap-core (`uap-core`)
- `tables/`: the tables written here, and the mapping tables that turn the
  sources' names into the pack's
- `build/`: the build, which checks the tables and makes, signs and
  compares packs
- `docs/FORMAT.md`: every file and cell of a pack, a table and a source

To check the tables and build a pack into `dist/`:

```sh
cargo run --locked -- check
cargo run --locked -- build
```

The build fetches `recog` and `uap-core` at their pinned commits with
`git`, keeping them in `target/sources`, and writes the source rules and
releases it left out, with the reason, to `dist/dropped.jsonl`. Once a week the
`Update sources` workflow fetches the latest version of every source and,
when what the build reads of one changed, opens a pull request that moves
it.

`changes.json` compares the pack with the previous release only when
`build` is given that release's pack, as `--previous <pack>`. CI and the
release job find the pack and pass it. `build` never looks for a release
itself: run as above, it skips the comparison and lists every rule as
added.

## Releases

Each release is one pack version, tagged `vYYYYMMDD.N`. Its assets are
`device-catalog-<version>.tar.zst` and its signature
`device-catalog-<version>.tar.zst.sig`.

Push one `v*` tag at a time, and wait for its release to finish before
pushing the next. Releases run one by one and only one can wait, so a tag
pushed while another is waiting replaces it. The replaced version is not
released, and once a newer version is out, running it again fails because
it is no longer newer than every release.

## License

Apache License 2.0. The pack's `NOTICE` carries the notices and licenses
of the public sources it includes.
