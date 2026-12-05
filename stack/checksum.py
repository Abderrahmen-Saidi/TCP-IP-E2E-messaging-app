"""The Internet checksum (RFC 1071), shared by IP, ICMP, UDP and TCP."""
import socket
import struct


def internet_checksum(data):
    """Sum the data as 16-bit words, fold the carries back in, flip the bits.

    Running this over data that already contains a correct checksum
    returns 0, which is how received packets are verified.
    """
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def pseudo_header_checksum(src_ip, dst_ip, proto, segment):
    """Checksum for TCP and UDP: also covers the IPs, which are not in their header."""
    pseudo = (socket.inet_aton(src_ip) + socket.inet_aton(dst_ip)
              + struct.pack("!BBH", 0, proto, len(segment)))
    return internet_checksum(pseudo + segment)
