#!/usr/bin/env bash
set -euo pipefail

# Download a release archive, unpack it, then install the user unit.
VERSION="2.0.0"
ARCHIVE="backup-${VERSION}.tar.gz"
URL="https://example.invalid/releases/${ARCHIVE}"
TMP_DIR="$(mktemp -d)"
UNIT_DIR="${HOME}/.config/systemd/user"

trap 'rm -rf "${TMP_DIR}"' EXIT

wget -q -O "${TMP_DIR}/${ARCHIVE}" "${URL}"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
chmod 0755 "${TMP_DIR}/backup-${VERSION}/bin/backup"
install -d "${UNIT_DIR}"
install -m 0644 "${TMP_DIR}/backup-${VERSION}/backup.service" "${UNIT_DIR}/backup.service"
systemctl --user daemon-reload
systemctl --user enable --now backup.service
