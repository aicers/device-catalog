# Sources

One directory for each public source a pack takes from. The files in it,
and which sources may be added, are described in
[`docs/FORMAT.md`](../docs/FORMAT.md#sources-what-the-pack-takes-from-others).

- `ieee-ra`: the IEEE Registration Authority's MA-L, MA-M and MA-S lists,
  as sorted copies of their prefixes and organization names in `files/`
- `recog`: Rapid7 Recog's DHCP vendor class, mDNS device-info and SSH
  banner fingerprints, and its HTTP server fingerprints of UPnP devices,
  fetched at the pinned commit
- `uap-core`: ua-parser's `regexes.yaml`, fetched at the pinned commit

The `Update sources` workflow moves them to their latest versions; see
`AGENTS.md`.
