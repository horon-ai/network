#!/usr/bin/env bash
# Only an explicit --publish requests a new tag. Never move an existing tag.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=horon-ai/network
[[ $# == 0 || ( $# == 1 && $1 == --publish ) ]] || { echo 'Usage: scripts/tag-release.sh [--publish]' >&2; exit 2; }
[[ $(gh repo view --json nameWithOwner --jq .nameWithOwner) == "$repo" ]] || { echo 'Wrong repository' >&2; exit 1; }
[[ -z $(git status --porcelain) ]] || { echo 'Commit or set aside local changes first' >&2; exit 1; }
sha=$(git rev-parse HEAD)
[[ $sha == "$(gh api "repos/$repo/commits/dev" --jq .sha)" ]] || { echo 'Check out the current dev commit' >&2; exit 1; }
version=$(cargo metadata --no-deps --locked --format-version 1 | jq -er '[.packages[].version] | unique | select(length == 1) | .[0]')
tag="v$version"
grep -Fq "## [$version]" CHANGELOG.md || { echo 'Add release notes to CHANGELOG.md first' >&2; exit 1; }
existing=$(git ls-remote --tags origin "refs/tags/$tag")
[[ -z $existing ]] || { echo "$tag already exists. Choose a new version." >&2; exit 1; }
for job in ci.yml:push release.yml:workflow_dispatch; do
  result=$(gh run list -R "$repo" --workflow "${job%:*}" --branch dev --commit "$sha" --event "${job#*:}" --limit 1 --json conclusion --jq '.[0].conclusion')
  [[ $result == success ]] || { echo "Need a successful $job on $sha" >&2; exit 1; }
done
printf 'Verified %s at %s\n' "$tag" "$sha"
if [[ ${1-} == --publish ]]; then
  git tag -a "$tag" "$sha" -m "Horon Network $version"
  git push origin "refs/tags/$tag"
fi
