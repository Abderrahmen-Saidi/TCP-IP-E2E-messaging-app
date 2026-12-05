"""IPv4: parse received packets and build our own."""
import socket
import struct

from stack.checksum import internet_checksum

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17

HEADER_FORMAT = "!BBHHHBBH4s4s"  # the 20 fixed bytes of every IPv4 header


def parse_ipv4(packet):
    if len(packet) < 20:
        raise ValueError("IPv4 packet too short")
    (version_ihl, tos, total_len, ident, flags_frag,
     ttl, proto, checksum, src, dst) = struct.unpack(HEADER_FORMAT, packet[:20])

    version = version_ihl >> 4
    header_len = (version_ihl & 0xF) * 4  # counted in 4-byte units; options make it > 20
    if version != 4 or header_len < 20 or len(packet) < header_len:
        raise ValueError("bad IPv4 header")
    if total_len < header_len or total_len > len(packet):
        raise ValueError("bad IPv4 total length")

    return {
        "header_len": header_len,
        "total_len": total_len,
        "ttl": ttl,
        "proto": proto,
        "checksum_ok": internet_checksum(packet[:header_len]) == 0,
        "src": socket.inet_ntoa(src),
        "dst": socket.inet_ntoa(dst),
        "payload": packet[header_len:total_len],
    }


def build_ipv4(src, dst, proto, payload, ttl=64):
    """Return a complete IPv4 packet: a 20-byte header (no options) plus payload."""
    header = struct.pack(
        HEADER_FORMAT,
        0x45,                # version 4, header length 5 x 4 = 20 bytes
        0,                   # type of service
        20 + len(payload),   # total length
        0,                   # identification
        0,                   # flags and fragment offset (no fragmentation)
        ttl,
        proto,
        0,                   # checksum placeholder, must be 0 while computing
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    checksum = internet_checksum(header)
    header = header[:10] + struct.pack("!H", checksum) + header[12:]
    return header + payload
