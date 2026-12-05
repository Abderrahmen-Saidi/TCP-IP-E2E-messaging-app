"""UDP: parse and build datagrams."""
import struct

from stack.checksum import pseudo_header_checksum
from stack.ipv4 import PROTO_UDP


def parse_udp(data, src_ip, dst_ip):
    if len(data) < 8:
        raise ValueError("UDP datagram too short")
    src_port, dst_port, length, checksum = struct.unpack("!HHHH", data[:8])
    if length < 8 or length > len(data):
        raise ValueError("bad UDP length")
    datagram = data[:length]
    if checksum == 0:
        checksum_ok = None  # in IPv4 a zero UDP checksum means "not used"
    else:
        checksum_ok = pseudo_header_checksum(src_ip, dst_ip, PROTO_UDP, datagram) == 0
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "checksum_ok": checksum_ok,
        "payload": datagram[8:],
    }

def build_udp(src_ip, dst_ip, src_port, dst_port, payload):
    """Return a UDP datagram (8-byte header + payload) with a valid checksum."""
    length = 8 + len(payload)
    datagram = struct.pack("!HHHH", src_port, dst_port, length, 0) + payload
    checksum = pseudo_header_checksum(src_ip, dst_ip, PROTO_UDP, datagram)
    if checksum == 0:
        checksum = 0xFFFF
    return datagram[:6] + struct.pack("!H", checksum) + datagram[8:]
