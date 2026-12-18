# device-catalog

Signed packs of device fingerprints and rules for inferring device type,
OS, vendor and role.

REview classifies the devices it observes with these packs. A pack
gathers the classification tables (MAC prefixes, DHCP, mDNS, TCP SYN,
SSDP, SSH banner and user-agent rules, role rules and the normalization
table) into one versioned, Ed25519-signed file. The repository holds the
public sources it pins, the tables written here, and the build that
turns them into a pack.

The repository, the pack format and the release are specified in
aicers/taco RFC 0052 (`rfcs/0052-dai-classification-roles.md`),
section 4.2.

## Releases

Each release is one pack version, tagged `vYYYYMMDD.N`. Its assets are
`device-catalog-<version>.tar.zst` and its signature
`device-catalog-<version>.tar.zst.sig`.

## License

Apache License 2.0. The pack's `NOTICE` carries the notices and licenses
of the public sources it includes.
