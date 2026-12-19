#!/bin/sh
# Checks that a procage binary cages on this host (macOS or Linux): a read
# outside the policy is refused, and the same read granted with --read
# succeeds. The release runs it on each binary before upload.
#
#   packaging/cage-check.sh target/aarch64-apple-darwin/release/procage
set -eu
bin="${1:?usage: cage-check.sh <procage binary>}"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
echo granted > "$dir/secret"
case "$(uname -s)" in
  Darwin)
    cat=/bin/cat
    rules='{"access": "read", "target": {"literal": "/"}},
      {"access": "read", "target": {"subpath": "/System"}},
      {"access": "read", "target": {"subpath": "/usr"}},
      {"access": "read", "target": {"subpath": "/bin"}}, {"access": "exec", "target": {"subpath": "/bin"}}' ;;
  Linux)
    cat=/usr/bin/cat
    rules='{"access": "read", "target": {"subpath": "/usr"}}, {"access": "exec", "target": {"subpath": "/usr"}},
      {"access": "read", "target": {"subpath": "/etc"}}' ;;
  *) echo "cage-check: unsupported host $(uname -s)" >&2; exit 1 ;;
esac
printf '{"version": 2, "fs": [%s]}\n' "$rules" > "$dir/policy.json"
"$bin" --version
"$bin" check "$dir/policy.json"
if "$bin" run -q -p "$dir/policy.json" -- "$cat" "$dir/secret"; then
  echo "cage-check: the cage let the command read outside the policy" >&2
  exit 1
fi
out=$("$bin" run -q -p "$dir/policy.json" --read "$dir" -- "$cat" "$dir/secret")
if [ "$out" != granted ]; then
  echo "cage-check: the granted read failed" >&2
  exit 1
fi
echo "cage-check: $bin cages on this host"
