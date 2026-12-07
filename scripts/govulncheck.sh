#!/usr/bin/env bash
# Runs govulncheck and fails on any finding except explicitly documented
# false positives.
#
# GO-2026-5288 is marked "UNREVIEWED" in the Go vulnerability database and
# lists every hysteria version as affected. The upstream advisory
# GHSA-9fw6-xgg2-mq9q says only <=2.8.1 is affected, and this module uses
# v2.14.0. Keep the exception explicit so every other finding still fails.
set -euo pipefail

IGNORED_IDS=${IGNORED_IDS:-GO-2026-5288}
OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT

set +e
govulncheck -json ./... >"$OUT" 2>&1
status=$?
set -e

python3 - "$OUT" "$IGNORED_IDS" "$status" <<'PY'
import json
import sys

path, ignored_raw, status_raw = sys.argv[1], sys.argv[2], sys.argv[3]
ignored = {item.strip() for item in ignored_raw.split(",") if item.strip()}
status = int(status_raw)

text = open(path, encoding="utf-8", errors="replace").read()
decoder = json.JSONDecoder()
index = 0
findings = set()
while index < len(text):
    while index < len(text) and text[index].isspace():
        index += 1
    if index >= len(text):
        break
    try:
        event, index = decoder.raw_decode(text, index)
    except json.JSONDecodeError:
        # govulncheck writes plain-text diagnostics to the same stream.
        break
    finding = event.get("finding")
    if finding and finding.get("osv"):
        findings.add(finding["osv"])

remaining = sorted(findings - ignored)
if remaining:
    sys.stderr.write("govulncheck: unreviewed vulnerabilities: " + ", ".join(remaining) + "\n")
    sys.stderr.write(text)
    sys.exit(3)
if findings:
    sys.stderr.write(
        "govulncheck: ignored documented false positive(s): "
        + ", ".join(sorted(findings))
        + "\n"
    )
if status != 0 and not findings:
    sys.stderr.write(text)
    sys.exit(status)
PY
