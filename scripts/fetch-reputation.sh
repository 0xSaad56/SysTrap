#!/usr/bin/env bash
#
# fetch-reputation.sh — build a SysTrap reputation.txt from public offline feeds.
#
# SysTrap's net_policy engine loads an IP reputation blocklist at startup from
# $SYSTRAP_REPUTATION (default: ./reputation.txt). Each line is an exact IP or a
# CIDR, optionally followed by a tag:
#     149.56.123.4          feodo-c2
#     185.220.100.0/22      firehol-l1
#
# This script pulls two low-false-positive feeds and emits that format:
#   - abuse.ch Feodo Tracker (active botnet C2 IPs)
#   - FireHOL level1 (aggregated, safe-to-block netsets incl. dshield/spamhaus)
#
# Usage:
#   ./fetch-reputation.sh [output_path]      # default: ./reputation.txt
#   SYSTRAP_REPUTATION=/etc/systrap/reputation.txt ./fetch-reputation.sh "$SYSTRAP_REPUTATION"
#
# Re-run periodically (feeds update every few minutes to hours). Requires curl.
set -euo pipefail

OUT="${1:-${SYSTRAP_REPUTATION:-reputation.txt}}"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

FEODO="https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
FIREHOL="https://iplists.firehol.org/files/firehol_level1.netset"

have() { command -v "$1" >/dev/null 2>&1; }
have curl || { echo "error: curl is required" >&2; exit 1; }

fetch() { curl -fsSL --max-time 60 "$1" 2>/dev/null || echo ""; }

{
    echo "# SysTrap reputation list — generated $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# sources: abuse.ch Feodo Tracker, FireHOL level1"

    # Feodo: plain IPs, '#' comments. Tag each as feodo-c2.
    fetch "$FEODO" | grep -vE '^\s*#' | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' \
        | awk '{print $1" feodo-c2"}'

    # FireHOL level1: IPs and CIDR netsets, '#' comments. Tag as firehol-l1.
    fetch "$FIREHOL" | grep -vE '^\s*#' \
        | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?' \
        | awk '{print $1" firehol-l1"}'
} | sort -u > "$TMP"

# Only replace the output if we actually got entries (avoid clobbering on outage).
COUNT=$(grep -cvE '^\s*#' "$TMP" || true)
if [ "${COUNT:-0}" -eq 0 ]; then
    echo "error: no entries fetched (network down or feeds changed); kept existing $OUT" >&2
    exit 1
fi

mv "$TMP" "$OUT"
trap - EXIT
echo "[+] Wrote $COUNT reputation entries to $OUT"
echo "    Use with: SYSTRAP_REPUTATION=$OUT ./bin/systrap --net=monitor -- <sample>"
