"""Step 2: answer ping. We pretend to be the host 10.0.0.2.

Run:   python3 responder.py
Then:  ping 10.0.0.2
"""
import os

from stack.icmp import ECHO_REQUEST, make_echo_reply, parse_icmp
from stack.ipv4 import PROTO_ICMP, build_ipv4, parse_ipv4
from stack.tun import open_tun

OUR_IP = "10.0.0.2"


def handle(packet):
    """Return the reply packet for an incoming packet, or None to ignore it."""
    try:
        ip = parse_ipv4(packet)
        if ip["dst"] != OUR_IP or ip["proto"] != PROTO_ICMP or not ip["checksum_ok"]:
            return None
        icmp = parse_icmp(ip["payload"])
    except ValueError:
        return None
    if icmp["type"] != ECHO_REQUEST or not icmp["checksum_ok"]:
        return None

    reply = make_echo_reply(ip["payload"])
    return build_ipv4(src=OUR_IP, dst=ip["src"], proto=PROTO_ICMP, payload=reply)


def main():
    fd = open_tun()
    print(f"Answering pings to {OUR_IP}... (Ctrl+C to stop)")
    answered = 0
    try:
        while True:
            reply = handle(os.read(fd, 2048))
            if reply:
                os.write(fd, reply)
                answered += 1
                print(f"echo reply #{answered} sent")
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
