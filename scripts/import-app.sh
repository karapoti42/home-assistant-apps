#!/usr/bin/env bash
# Copy a built app in from the repo it is developed in: scripts/import-app.sh <source repo> <app>
# The source repo needs deploy/build-home-assistant-app.sh, which must write dist/<app>.
set -euo pipefail

if [[ $# -ne 2 || ! $2 =~ ^[a-z0-9_-]+$ ]]; then
  echo "Usage: $0 <source repo> <app>" >&2
  exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
source=$(cd "$1" && pwd)
app=$2

if [[ -n $(git -C "$source" status --porcelain) ]]; then
  echo "$source has uncommitted changes; commit them first, so the app matches a known commit." >&2
  exit 1
fi

"$source/deploy/build-home-assistant-app.sh"
new="$source/dist/$app"
[[ -f $new/config.yaml ]] || { echo "No app at $new" >&2; exit 1; }

version() { sed -n 's/^version: *//p' "$1/config.yaml" | tr -d "\"'"; }
if [[ -d $root/$app ]] && ! diff -rq "$root/$app" "$new" >/dev/null && [[ $(version "$root/$app") == $(version "$new") ]]; then
  echo "$app changed but is still version $(version "$new"). Raise version in the source repo first." >&2
  exit 1
fi

rm -rf "${root:?}/$app"
cp -r "$new" "$root/$app"
python3 "$root/scripts/check.py"
echo "Imported $app $(version "$new") from commit $(git -C "$source" rev-parse --short HEAD)."
