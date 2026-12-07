import unittest

from stack.flow_connection import FlowControlConnection
from stack.ipv4 import build_ipv4, parse_ipv4
from stack.tcp import FLAG_VALUES, parse_tcp
from tcp_server import TcpServer
from tests.helpers import tcp_segment
from tests.test_reliable_connection import FakeClock

SYN, ACK, PSH = (FLAG_VALUES[n] for n in ("SYN", "ACK", "PSH"))
CLIENT, SERVER = "10.0.0.1", "10.0.0.2"


def packet(seq, ack, flags, payload=b"", window=65535):
    return build_ipv4(CLIENT, SERVER, 6, tcp_segment(40000, 7, seq, ack, flags, payload, window))


def parse_reply(raw):
    return parse_tcp(parse_ipv4(raw)["payload"], SERVER, CLIENT)


class TestFlowControlThroughTheServer(unittest.TestCase):
    def test_a_slow_reader_never_gets_more_than_its_window(self):
        window = 2000
        clock = FakeClock()
        server = TcpServer(connection_class=lambda: FlowControlConnection(isn=1000, clock=clock))
        server.handle(packet(500, 0, SYN, window=window))
        server.handle(packet(501, 1001, ACK, window=window))

        data = bytes(i % 251 for i in range(6000))
        client_end = 501 + len(data)
        to_client = server.handle(packet(501, 1001, PSH | ACK, data, window=window))

        received = {}          # seq -> bytes the client has got
        acked = 1001           # the client's cumulative acknowledgement
        for _ in range(100):
            for raw in to_client:
                seg = parse_reply(raw)
                received[seg["seq"]] = seg["payload"]
                # the rule under test: never more than `window` bytes beyond what is acknowledged
                self.assertLessEqual(seg["seq"] + len(seg["payload"]) - acked, window)
            while acked in received:
                acked += len(received[acked])
            if acked == 1001 + len(data):
                break
            to_client = server.handle(packet(client_end, acked, ACK, window=window))

        echoed = b"".join(received[s] for s in sorted(received))
        self.assertEqual(echoed, data)


if __name__ == "__main__":
    unittest.main()
