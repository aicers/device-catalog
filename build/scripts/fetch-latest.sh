#!/usr/bin/env bash
# Fetches what `device-catalog update` compares the sources with: the
# latest version of each.
#
#   fetch-latest.sh DIR
#
# Run from the root of the repository. Writes the three IEEE registry
# lists, as IEEE publishes them, to DIR/ieee-ra/, what the API of
# endoflife.date gives for each product taken to DIR/endoflife-date/, and
# the latest commit of each source fetched from Git to DIR/commits, as
# `name=commit` lines.
# Fails when anything cannot be fetched; `device-catalog update` checks the
# form of what was.
set -euo pipefail

dir="$1"
mkdir -p "${dir}/ieee-ra" "${dir}/endoflife-date"

for path in oui/oui.csv oui28/mam.csv oui36/oui36.csv; do
  curl --fail --silent --show-error --location --proto '=https' \
    --retry 3 --output "${dir}/ieee-ra/${path##*/}" \
    "https://standards-oui.ieee.org/${path}"
done

# `PRODUCTS` of build/src/convert/endoflife.rs.
for product in almalinux amazon-linux debian freebsd macos oracle-linux rhel \
  rocky-linux sles ubuntu windows windows-server; do
  curl --fail --silent --show-error --location --proto '=https' \
    --retry 3 --output "${dir}/endoflife-date/${product}.json" \
    "https://endoflife.date/api/v1/products/${product}/"
done

: >"${dir}/commits"
for name in recog uap-core; do
  url="$(jq --raw-output .url "sources/${name}/source.json")"
  listing="$(GIT_TERMINAL_PROMPT=0 git ls-remote -- "${url}" HEAD)"
  printf '%s=%s\n' "${name}" "${listing%%[[:space:]]*}" >>"${dir}/commits"
done
