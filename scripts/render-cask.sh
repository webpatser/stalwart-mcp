#!/usr/bin/env bash
# Render the Homebrew cask for a release from packaging/homebrew/stalwart-mcp.rb.tmpl
# and print it on stdout.
#
# Usage:
#   scripts/render-cask.sh <version> <aarch64-sha256> <x86_64-sha256>
#
# The version is the Cargo.toml version without the leading v (e.g. 1.3.1-2);
# the checksums are those of the two *-apple-darwin.tar.gz archives.

set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: $0 <version> <aarch64-sha256> <x86_64-sha256>" >&2
  exit 2
fi

version=$1
sha_arm=$2
sha_intel=$3

if [[ ! $version =~ ^[0-9]+(\.[0-9]+)+(-[0-9]+)?$ ]]; then
  echo "error: unexpected version: $version" >&2
  exit 1
fi
for sha in "$sha_arm" "$sha_intel"; do
  if [[ ! $sha =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: not a lowercase SHA-256: $sha" >&2
    exit 1
  fi
done

template="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/packaging/homebrew/stalwart-mcp.rb.tmpl"

# The values are validated above, so they hold no sed metacharacters.
sed \
  -e "s/@VERSION@/$version/g" \
  -e "s/@SHA256_ARM@/$sha_arm/g" \
  -e "s/@SHA256_INTEL@/$sha_intel/g" \
  "$template"
