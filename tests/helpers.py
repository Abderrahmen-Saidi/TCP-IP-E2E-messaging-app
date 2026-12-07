"""Small builders used only by the tests to make valid packets by hand."""
import struct

from stack.checksum import internet_checksum, pseudo_header_checksum

SRC, DST = "10.0.0.1", "10.0.0.2"


def echo_request(ident, seq, payload):
    msg = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + payload
    return msg[:2] + struct.pack("!H", internet_checksum(msg)) + msg[4:]


def udp_datagram(sport, dport, payload):
    seg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return seg[:6] + struct.pack("!H", pseudo_header_checksum(SRC, DST, 17, seg)) + seg[8:]


def tcp_segment(sport, dport, seq, ack, flags, payload=b"", window=65535):
    seg = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, window, 0, 0) + payload
    return seg[:16] + struct.pack("!H", pseudo_header_checksum(SRC, DST, 6, seg)) + seg[18:]
