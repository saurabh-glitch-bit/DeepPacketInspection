#!/usr/bin/env bash
# Capture a small sample of live traffic into sample.pcap for benchmarking.
# Run this, then browse a few websites for ~15 seconds.
#
#   sudo ./capture_sample.sh
#
# Then benchmark on the captured traffic:
#   ./benchmark sample.pcap 50

set -e

OUT="sample.pcap"
COUNT="${1:-2000}"   # number of packets to capture (default 2000)

if ! command -v tcpdump >/dev/null 2>&1; then
    echo "tcpdump not found. Install it with:  sudo apt install tcpdump"
    exit 1
fi

echo "Capturing $COUNT packets into $OUT ..."
echo "Browse some websites now. Capture stops automatically."
tcpdump -c "$COUNT" -w "$OUT"
echo "Saved $OUT"
echo "Now run:  ./benchmark $OUT 50"