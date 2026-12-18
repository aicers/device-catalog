#!/usr/bin/env bash
# Publishes a pack and its signature as the release of an existing tag.
#
#   publish-release.sh VERSION PACK
#
# The signature is PACK.sig. The release is a draft, which nobody but the
# maintainers sees, until both files are on it. A run that stops halfway
# leaves the draft behind, and the next run for the tag replaces it.
#
# Needs `gh` with a GH_TOKEN that may write contents, and the repository in
# GH_REPO.
set -euo pipefail

version="$1"
pack="$2"
sig="${pack}.sig"
tag="v${version}"

# Name and size of each file, as `gh` reports the uploaded assets below.
expected="$(
  for file in "${pack}" "${sig}"; do
    printf '%s %s uploaded\n' "$(basename "${file}")" "$(wc -c <"${file}" | tr -d ' ')"
  done | sort
)"

export TAG="${tag}"
stale="$(gh api --paginate "repos/${GH_REPO}/releases?per_page=100" \
  --jq '.[] | select(.draft and .tag_name == env.TAG) | .id')"
for id in ${stale}; do
  gh api --method DELETE "repos/${GH_REPO}/releases/${id}"
done

gh release create "${tag}" --draft --verify-tag \
  --title "${tag}" \
  --notes "Classification pack ${version}. The pack's changes.json lists the rules and sources that differ from the previous version." \
  "${pack}" "${sig}"

uploaded="$(gh release view "${tag}" --json assets \
  --jq '.assets[] | "\(.name) \(.size) \(.state)"' | sort)"
if [ "${uploaded}" != "${expected}" ]; then
  echo "The draft does not hold the pack and its signature:" >&2
  echo "${uploaded}" >&2
  exit 1
fi

gh release edit "${tag}" --draft=false --latest
