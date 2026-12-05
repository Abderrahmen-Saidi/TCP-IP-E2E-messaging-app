"""TCP: parse and build segments."""
import struct

from stack.checksum import pseudo_header_checksum
from stack.ipv4 import PROTO_TCP

FLAG_BITS = [("FIN", 0x01), ("SYN", 0x02), ("RST", 0x04), ("PSH", 0x08),
             ("ACK", 0x10), ("URG", 0x20), ("ECE", 0x40), ("CWR", 0x80)]
FLAG_VALUES = dict(FLAG_BITS)


def parse_tcp(data, src_ip, dst_ip):
    if len(data) < 20:
        raise ValueError("TCP segment too short")
    (src_port, dst_port, seq, ack,
     offset_flags, window, checksum, urgent) = struct.unpack("!HHIIHHHH", data[:20])

    header_len = (offset_flags >> 12) * 4  # counted in 4-byte units, like IPv4
    if header_len < 20 or header_len > len(data):
        raise ValueError("bad TCP header length")
    flag_value = offset_flags & 0xFF

    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "flags": [name for name, bit in FLAG_BITS if flag_value & bit],
        "window": window,
        "checksum_ok": pseudo_header_checksum(src_ip, dst_ip, PROTO_TCP, data) == 0,
        "options": data[20:header_len],
        "payload": data[header_len:],
    }


def build_tcp(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload=b"", window=65535):
    """Return a TCP segment (20-byte header, no options, + payload).

    flags is a collection of flag names, for example {"SYN", "ACK"}.
    """
    flag_value = sum(FLAG_VALUES[name] for name in flags)
    header = struct.pack("!HHIIHHHH", src_port, dst_port, seq, ack,
                         (5 << 12) | flag_value, window, 0, 0)  # header length 5 x 4 = 20
    segment = header + payload
    checksum = pseudo_header_checksum(src_ip, dst_ip, PROTO_TCP, segment)
    # unlike UDP, a computed checksum of 0 is simply sent as 0
    return segment[:16] + struct.pack("!H", checksum) + segment[18:]
