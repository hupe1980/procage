#!/usr/bin/env bash
# Render the Homebrew formula for a release from its checksums.txt.
#
#   packaging/homebrew/formula.sh 0.15.0 checksums.txt > Formula/procage.rb
#
# Refuses a missing or malformed checksum and a placeholder left in the output.
set -euo pipefail
version="${1:?usage: formula.sh <version> <checksums.txt>}"
sums="${2:?usage: formula.sh <version> <checksums.txt>}"
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "formula: $version is not a release version (X.Y.Z)" >&2
  exit 1
fi
out="$(sed "s/@VERSION@/$version/g" "$(dirname "$0")/procage.rb.in")"
for archive in procage-darwin-aarch64 procage-linux-aarch64 procage-linux-x86_64; do
  sum="$(awk -v a="$archive.tar.gz" '$2 == a || $2 == "*" a { print $1 }' "$sums")"
  if ! [[ "$sum" =~ ^[0-9a-f]{64}$ ]]; then
    echo "formula: no checksum for $archive.tar.gz in $sums" >&2
    exit 1
  fi
  out="${out//@SHA256_$archive@/$sum}"
done
if grep -q '@[A-Za-z0-9_-]*@' <<<"$out"; then
  echo "formula: a placeholder was left" >&2
  exit 1
fi
printf '%s\n' "$out"
