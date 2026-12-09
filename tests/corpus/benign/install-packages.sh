#!/usr/bin/env bash
set -euo pipefail

# Install the command line tools that this machine needs.
sudo apt-get update
sudo apt-get install -y curl git ripgrep
sudo systemctl enable --now cron.service

if ! command -v rg >/dev/null 2>&1; then
    echo "ripgrep is missing" >&2
    exit 1
fi
