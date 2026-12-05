"""ICMP: parse messages and answer echo requests (ping)."""
import struct

from stack.checksum import internet_checksum

ECHO_REPLY = 0
ECHO_REQUEST = 8


def parse_icmp(data):
    if len(data) < 8:
        raise ValueError("ICMP message too short")
    type_, code, checksum, rest = struct.unpack("!BBH4s", data[:8])
    message = {
        "type": type_,
        "code": code,
        "checksum_ok": internet_checksum(data) == 0,  # ICMP covers header and payload
        "payload": data[8:],
    }
    if type_ in (ECHO_REPLY, ECHO_REQUEST):
        message["id"], message["seq"] = struct.unpack("!HH", rest)
    return message


def make_echo_reply(request):
    """Turn an ICMP echo request into the matching echo reply.

    Only the type changes (8 -> 0). Code, id, sequence number and payload are
    copied unchanged, then the checksum is recomputed because the type changed.
    """
    if len(request) < 8 or request[0] != ECHO_REQUEST:
        raise ValueError("not an ICMP echo request")
    reply = bytes([ECHO_REPLY, request[1], 0, 0]) + request[4:]  # checksum = 0 for now
    checksum = internet_checksum(reply)
    return reply[:2] + struct.pack("!H", checksum) + reply[4:]
