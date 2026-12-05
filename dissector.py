"""Step 1: print every packet that arrives on tun0, decoded layer by layer.

Run:   python3 dissector.py          (hides multicast background noise)
       python3 dissector.py --all    (shows everything)
"""
import os
import sys

from stack.icmp import parse_icmp
from stack.ipv4 import PROTO_ICMP, PROTO_TCP, PROTO_UDP, parse_ipv4
from stack.tcp import parse_tcp
from stack.tun import open_tun
from stack.udp import parse_udp


def status(checksum_ok):
    if checksum_ok is None:
        return "none"
    return "ok" if checksum_ok else "BAD"


def describe(packet):
    """Return (one-line description, parsed IP header) for a raw IP packet."""
    ip = parse_ipv4(packet)
    line = (f"{ip['src']} > {ip['dst']} ttl={ip['ttl']} len={ip['total_len']} "
            f"ip-csum={status(ip['checksum_ok'])} | ")

    if ip["proto"] == PROTO_ICMP:
        icmp = parse_icmp(ip["payload"])
        line += f"ICMP type={icmp['type']} code={icmp['code']} csum={status(icmp['checksum_ok'])}"
        if "id" in icmp:
            line += f" id={icmp['id']} seq={icmp['seq']}"
    elif ip["proto"] == PROTO_UDP:
        udp = parse_udp(ip["payload"], ip["src"], ip["dst"])
        line += (f"UDP {udp['src_port']} > {udp['dst_port']} "
                 f"len={len(udp['payload'])} csum={status(udp['checksum_ok'])}")
    elif ip["proto"] == PROTO_TCP:
        tcp = parse_tcp(ip["payload"], ip["src"], ip["dst"])
        line += (f"TCP {tcp['src_port']} > {tcp['dst_port']} flags={','.join(tcp['flags'])} "
                 f"seq={tcp['seq']} ack={tcp['ack']} win={tcp['window']} "
                 f"len={len(tcp['payload'])} csum={status(tcp['checksum_ok'])}")
    else:
        line += f"protocol {ip['proto']}"
    return line, ip


def is_multicast(ip):
    return 224 <= int(ip.split(".")[0]) <= 239


def main():
    show_all = "--all" in sys.argv
    fd = open_tun()
    print("Listening on tun0... (Ctrl+C to stop)")
    try:
        while True:
            packet = os.read(fd, 2048)
            if not packet or packet[0] >> 4 != 4:  # skip IPv6 and empty reads
                continue
            try:
                line, ip = describe(packet)
            except ValueError as error:
                print(f"malformed packet: {error}")
                continue
            if show_all or not is_multicast(ip["dst"]):
                print(line)
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
