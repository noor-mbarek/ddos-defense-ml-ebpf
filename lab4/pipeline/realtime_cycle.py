#!/usr/bin/env python3
import os
import sys
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import realtime


def sh(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def main(iface, secs):
    pcap = tempfile.mkstemp(suffix=".pcap")[1]
    print(f"capturing {secs}s on {iface}")
    subprocess.run(["timeout", str(secs), "tcpdump", "-i", iface,
                    "-w", pcap, "-U", "ip and (tcp or udp)"])
    rows = realtime.extract_and_classify(pcap)
    os.remove(pcap)

    mal = [r for r in rows if r["result"] == "Malicious"]
    print(f"{len(rows)} flows  ->  Normal: {len(rows) - len(mal)}   Malicious: {len(mal)}")
    for r in rows:
        print(f"  {r['result']:<9} {r['src_ip']}:{r['src_port']} -> {r['dst_ip']}:{r['dst_port']}  {r['timestamp']}")

    if not mal:
        return 0
    if iface not in sh(["xdp-filter", "status"]).stdout:
        sh(["xdp-filter", "load", "-m", "skb", iface])
    for ip in sorted({r["src_ip"] for r in mal}):
        print("blocking", ip)
        sh(["xdp-filter", "ip", ip, "-m", "src"])
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: realtime_cycle.py <interface> [seconds]")
        sys.exit(1)
    sys.exit(main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 8))
