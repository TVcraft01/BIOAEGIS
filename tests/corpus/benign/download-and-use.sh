#!/usr/bin/env bash
set -euo pipefail

# Download a release archive, check that it extracted, then use the tool.
VERSION="1.2.3"
URL="https://example.invalid/releases/tool-${VERSION}.tar.gz"
TMP_DIR="$(mktemp -d)"
ARCHIVE="${TMP_DIR}/tool.tar.gz"

cleanup() { rm -rf "${TMP_DIR}"; }
trap cleanup EXIT

curl -fsSL -o "${ARCHIVE}" "${URL}"
tar -xzf "${ARCHIVE}" -C "${TMP_DIR}"
"${TMP_DIR}/tool-${VERSION}/bin/tool" --version
