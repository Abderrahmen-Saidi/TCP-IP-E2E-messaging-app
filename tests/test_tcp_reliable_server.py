import random
import unittest

from stack.connection import Connection
from stack.ipv4 import build_ipv4, parse_ipv4
from stack.reliable_connection import ReliableConnection
from stack.tcp import FLAG_VALUES, parse_tcp
from tcp_server import TcpServer
from tests.helpers import tcp_segment
from tests.test_reliable_connection import FakeClock

SYN, ACK, PSH = (FLAG_VALUES[n] for n in ("SYN", "ACK", "PSH"))
CLIENT, SERVER = "10.0.0.1", "10.0.0.2"


def packet(sport, dport, seq, ack, flags, payload=b""):
    return build_ipv4(CLIENT, SERVER, 6, tcp_segment(sport, dport, seq, ack, flags, payload))


def parse_reply(raw):
    ip = parse_ipv4(raw)
    return ip, parse_tcp(ip["payload"], ip["src"], ip["dst"])


def make_server(clock, log=None):
    return TcpServer(connection_class=lambda: ReliableConnection(isn=1000, clock=clock), log=log)


def connect(server):
    server.handle(packet(40000, 7, 500, 0, SYN))
    server.handle(packet(40000, 7, 501, 1001, ACK))


class TestTimersInTheServer(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.server = make_server(self.clock)
        connect(self.server)

    def test_no_timer_means_no_timeout_and_nothing_to_send(self):
        self.assertIsNone(self.server.next_timeout())
        self.assertEqual(self.server.tick(), [])

    def test_lost_echo_is_sent_again(self):
        [first] = self.server.handle(packet(40000, 7, 501, 1001, PSH | ACK, b"hello"))  # pretend it is lost
        self.assertAlmostEqual(self.server.next_timeout(), 0.5)
        self.assertEqual(self.server.tick(), [])          # too early
        self.clock.now = 0.5
        [again] = self.server.tick()
        self.assertEqual(parse_reply(again)[1]["payload"], b"hello")
        self.assertEqual(parse_reply(again)[1]["seq"], parse_reply(first)[1]["seq"])
        self.assertTrue(parse_reply(again)[0]["checksum_ok"] and parse_reply(again)[1]["checksum_ok"])

    def test_acknowledged_echo_is_not_sent_again(self):
        self.server.handle(packet(40000, 7, 501, 1001, PSH | ACK, b"hello"))
        self.server.handle(packet(40000, 7, 506, 1006, ACK))
        self.clock.now = 10
        self.assertEqual(self.server.tick(), [])
        self.assertIsNone(self.server.next_timeout())

    def test_resends_are_logged(self):
        lines = []
        server = make_server(self.clock, log=lines.append)
        connect(server)
        server.handle(packet(40000, 7, 501, 1001, PSH | ACK, b"hello"))
        self.clock.now = 0.5
        server.tick()
        self.assertTrue(any("sending seq=1001 again" in line for line in lines))

    def test_connection_is_forgotten_when_the_client_never_answers(self):
        self.server.handle(packet(40000, 7, 501, 1001, PSH | ACK, b"hello"))
        for _ in range(20):
            wait = self.server.next_timeout()
            if wait is None:
                break
            self.clock.now += wait
            self.server.tick()
        self.assertEqual(len(self.server.connections), 0)

    def test_connections_without_timers_are_left_alone(self):
        server = TcpServer(connection_class=Connection)   # the plain step 4 connection
        connect(server)
        self.assertEqual(server.tick(), [])
        self.assertIsNone(server.next_timeout())


class TestLossyLink(unittest.TestCase):
    def test_echo_arrives_complete_and_in_order_despite_losing_40_percent(self):
        rng = random.Random(7)
        clock = FakeClock()
        server = make_server(clock)
        connect(server)

        data = bytes(range(256)) * 12            # 3072 bytes, echoed as 6 segments
        client_seq_end = 501 + len(data)
        to_client = server.handle(packet(40000, 7, 501, 1001, PSH | ACK, data))
        received = {}                             # what actually reached the client: seq -> bytes
        contiguous = 1001                         # next byte the client is waiting for

        for _ in range(300):
            for raw in to_client:
                if rng.random() < 0.4:            # lost on the way to the client
                    continue
                seg = parse_reply(raw)[1]
                received[seg["seq"]] = seg["payload"]
            while contiguous in received:
                contiguous += len(received[contiguous])
            if contiguous == 1001 + len(data):
                break
            # the client acknowledges what it has, then time passes and our timer may fire
            to_client = server.handle(packet(40000, 7, client_seq_end, contiguous, ACK))
            clock.now += 0.6
            to_client += server.tick()

        echoed = b"".join(received[s] for s in sorted(received))
        self.assertEqual(echoed, data)
        server.handle(packet(40000, 7, client_seq_end, contiguous, ACK))   # final cumulative ACK
        clock.now += 10
        self.assertEqual(server.tick(), [])       # everything acknowledged: nothing left to resend


if __name__ == "__main__":
    unittest.main()
