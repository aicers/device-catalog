#!/usr/bin/env bash
# Fetches what `device-catalog update` compares the sources with: the
# latest version of each.
#
#   fetch-latest.sh DIR
#
# Run from the root of the repository. Writes the three IEEE registry
# lists, as IEEE publishes them, to DIR/ieee-ra/, and the latest commit of
# each source fetched from Git to DIR/commits, as `name=commit` lines.
# Fails when anything cannot be fetched; `device-catalog update` checks the
# form of what was.
set -euo pipefail

dir="$1"
mkdir -p "${dir}/ieee-ra"

for path in oui/oui.csv oui28/mam.csv oui36/oui36.csv; do
  curl --fail --silent --show-error --location --proto '=https' \
    --retry 3 --output "${dir}/ieee-ra/${path##*/}" \
    "https://standards-oui.ieee.org/${path}"
done

: >"${dir}/commits"
for name in recog uap-core; do
  url="$(jq --raw-output .url "sources/${name}/source.json")"
  listing="$(GIT_TERMINAL_PROMPT=0 git ls-remote -- "${url}" HEAD)"
  printf '%s=%s\n' "${name}" "${listing%%[[:space:]]*}" >>"${dir}/commits"
done
