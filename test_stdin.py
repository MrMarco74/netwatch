import sys
from scapy.utils import PcapReader

def test():
    count = 0
    with PcapReader(sys.stdin.buffer) as pcap:
        for pkt in pcap:
            count += 1
            if count > 5:
                break
    print(f"Read {count} packets")

if __name__ == "__main__":
    test()
