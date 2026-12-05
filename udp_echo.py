"""Step 3: UDP echo server. We are the host 10.0.0.2 and echo back anything
sent to UDP port 7. Ping still works too.

Run:   python3 udp_echo.py
Then:  echo hello | nc -u -w1 10.0.0.2 7
"""
import os

import responder
from stack.ipv4 import PROTO_UDP, build_ipv4, parse_ipv4
from stack.tun import open_tun
from stack.udp import build_udp, parse_udp

OUR_IP = responder.OUR_IP
ECHO_PORT = 7  # the traditional port for the echo service


def handle_udp(packet):
    """Return the echo reply for a UDP datagram addressed to us, or None to ignore it."""
    try:
        ip = parse_ipv4(packet)
        if ip["dst"] != OUR_IP or ip["proto"] != PROTO_UDP or not ip["checksum_ok"]:
            return None
        udp = parse_udp(ip["payload"], ip["src"], ip["dst"])
    except ValueError:
        return None
    if udp["dst_port"] != ECHO_PORT or udp["checksum_ok"] is False:
        return None

    reply = build_udp(OUR_IP, ip["src"], ECHO_PORT, udp["src_port"], udp["payload"])
    return build_ipv4(OUR_IP, ip["src"], PROTO_UDP, reply)


def handle(packet):
    """Answer ping (step 2) or echo UDP (step 3); ignore everything else."""
    return responder.handle(packet) or handle_udp(packet)


def main():
    fd = open_tun()
    print(f"{OUR_IP}: answering ping and echoing UDP port {ECHO_PORT}... (Ctrl+C to stop)")
    sent = 0
    try:
        while True:
            reply = handle(os.read(fd, 2048))
            if reply:
                os.write(fd, reply)
                sent += 1
                print(f"reply #{sent} sent")
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
