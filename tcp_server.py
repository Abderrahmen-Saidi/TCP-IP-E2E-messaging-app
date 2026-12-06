"""Steps 4 and 5a: a TCP echo server on port 7. It completes handshakes, sends
back everything it receives, and closes connections cleanly. Ping and UDP echo
still work.

Run:   python3 tcp_server.py
Then:  nc -v 10.0.0.2 7        (type something, it comes back; Ctrl+C to close)
"""
import os

import udp_echo
from stack.connection import CLOSED, Connection, seq_add
from stack.echo_connection import EchoConnection
from stack.ipv4 import PROTO_TCP, build_ipv4, parse_ipv4
from stack.tcp import build_tcp, parse_tcp
from stack.tun import open_tun

OUR_IP = udp_echo.OUR_IP
LISTEN_PORT = 7


def segment_length(seg):
    """How much sequence space a segment uses: its data, plus one each for SYN and FIN."""
    return len(seg["payload"]) + ("SYN" in seg["flags"]) + ("FIN" in seg["flags"])


def reset_for(seg):
    """The RST a host sends for a segment that belongs to no connection (RFC 9293, 3.5.2)."""
    if "ACK" in seg["flags"]:
        return ({"RST"}, seg["ack"], 0)
    return ({"RST", "ACK"}, 0, seq_add(seg["seq"], segment_length(seg)))


class TcpServer:
    def __init__(self, ip=OUR_IP, port=LISTEN_PORT, log=None, connection_class=Connection):
        self.ip = ip
        self.port = port
        self.connection_class = connection_class
        self.connections = {}  # (peer ip, peer port) -> Connection
        self.log = log or (lambda message: None)

    def handle(self, packet):
        """Return a list of packets to send in answer to one incoming packet."""
        try:
            ip = parse_ipv4(packet)
            if ip["dst"] != self.ip or ip["proto"] != PROTO_TCP or not ip["checksum_ok"]:
                return []
            seg = parse_tcp(ip["payload"], ip["src"], ip["dst"])
        except ValueError:
            return []
        if not seg["checksum_ok"]:
            return []

        peer = (ip["src"], seg["src_port"])
        conn = self.connections.get(peer) if seg["dst_port"] == self.port else None

        if conn is None:
            opens = "SYN" in seg["flags"] and "ACK" not in seg["flags"]
            if seg["dst_port"] == self.port and opens:
                conn = self.connections[peer] = self.connection_class()
            elif "RST" in seg["flags"]:
                return []  # never answer a RST with a RST
            else:
                return [self._packet(peer, seg["dst_port"], reset_for(seg))]

        before = conn.state
        replies = conn.on_segment(seg)
        if conn.state != before:
            self.log(f"{peer[0]}:{peer[1]}  {before} -> {conn.state}")
        if conn.state == CLOSED:
            del self.connections[peer]
        return [self._packet(peer, self.port, reply) for reply in replies]

    def _packet(self, peer, local_port, reply):
        flags, seq, ack, *data = reply  # segments that carry data have a 4th item: the payload
        payload = data[0] if data else b""
        tcp = build_tcp(self.ip, peer[0], local_port, peer[1], seq, ack, flags, payload)
        return build_ipv4(self.ip, peer[0], PROTO_TCP, tcp)


def main():
    fd = open_tun()
    server = TcpServer(log=print, connection_class=EchoConnection)
    print(f"{OUR_IP}: ping, UDP echo on 7, TCP connections on {LISTEN_PORT}... (Ctrl+C to stop)")
    try:
        while True:
            packet = os.read(fd, 2048)
            simple = udp_echo.handle(packet)  # ping and UDP echo from steps 2 and 3
            for reply in ([simple] if simple else server.handle(packet)):
                os.write(fd, reply)
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
