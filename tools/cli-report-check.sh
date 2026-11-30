#!/usr/bin/env bash
# End-to-end CLI report check with isolated private storage.
# Usage: bash tools/cli-report-check.sh
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

TMP="${TMPDIR:-/tmp}/naab-cli-$$"
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT

HOME="$TMP" php naab-syscheck.php --storage
HOME="$TMP" php naab-syscheck.php --report > "$TMP/report.json"
php tests/report-invariant.php "$TMP/report.json"
