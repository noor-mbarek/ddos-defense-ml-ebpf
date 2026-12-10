#!/bin/bash
set -e
IN="${1:?usage: ./run_demo.sh <capture.pcap(ng)>}"
DC="docker compose -f $(dirname "$0")/docker/compose.yaml"
BASE="$(basename "${IN%.*}")"
PCAP="captures/${BASE}.pcap"
FLOWS="flows/${BASE}_flows.csv"

echo "== 1/3 convert to pcap =="
$DC run --rm lab2 editcap -F pcap "$IN" "$PCAP"

echo "== 2/3 extract flows =="
$DC run --rm lab2 python scripts/pcap_to_flows.py "$PCAP" "$FLOWS"

echo "== 3/3 classify =="
$DC run --rm lab2 python scripts/predict_flows.py "$FLOWS"
