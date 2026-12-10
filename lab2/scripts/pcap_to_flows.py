#!/usr/bin/env python3
import sys
from decimal import Decimal
from datetime import datetime

from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP, UDP
from cicflowmeter.flow_session import generate_session_class
from cicflowmeter.features import packet_time


class _DecimalSafeDatetime(datetime):
    @classmethod
    def fromtimestamp(cls, t, tz=None):
        return datetime.fromtimestamp(float(t), tz)


packet_time.datetime = _DecimalSafeDatetime


def main(pcap_in: str, csv_out: str) -> int:
    cls = generate_session_class(output_mode="flow", output_file=csv_out, url_model=None)
    try:
        session = cls()
    except TypeError:
        session = cls(prn=None, store=False)

    fed = 0
    for pkt in PcapReader(pcap_in):
        if IP in pkt and (TCP in pkt or UDP in pkt):
            pkt.time = Decimal(str(float(pkt.time)))
            session.on_packet_received(pkt)
            fed += 1

    session.garbage_collect(None)
    print(f"fed {fed} IPv4 tcp/udp packets -> {csv_out}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: pcap_to_flows.py input.pcap output.csv")
    sys.exit(main(sys.argv[1], sys.argv[2]))
