"""Step 5b: reliable sending.

Every segment that uses up sequence numbers (our SYN-ACK, echoed data, our FIN)
is kept until the client acknowledges it, and is sent again if no
acknowledgement arrives in time.
"""
import time

from stack.connection import CLOSED, seq_add
from stack.echo_connection import EchoConnection


def seq_leq(a, b):
    """a <= b for 32-bit sequence numbers that wrap around."""
    return ((b - a) & 0xFFFFFFFF) < 0x80000000


def sequence_space(reply):
    """How many sequence numbers a reply uses: its data, plus one each for SYN and FIN."""
    flags, _seq, _ack, *data = reply
    return (len(data[0]) if data else 0) + ("SYN" in flags) + ("FIN" in flags)


class ReliableConnection(EchoConnection):
    INITIAL_RTO = 0.5   # seconds to wait for an ACK before sending again
    MAX_RTO = 8.0       # the wait doubles after every resend, up to this
    MAX_RETRIES = 8     # after this many resends of the same segment we give up

    def __init__(self, isn=None, clock=time.monotonic):
        super().__init__(isn)
        self.clock = clock       # injectable, so tests can control time
        self.unacked = []        # sent but not yet acknowledged, oldest first
        self.rto = self.INITIAL_RTO
        self.retries = 0
        self.deadline = None     # when the retransmission timer fires; None = timer off

    def on_segment(self, seg):
        self._process_ack(seg)
        replies = super().on_segment(seg)
        for reply in replies:
            self._track(reply)
        if self.state == CLOSED:
            self._stop_timer()
        return replies

    def _track(self, reply):
        """Remember a segment we just sent, so we can resend it if needed."""
        flags, seq, _ack, *data = reply
        space = sequence_space(reply)
        if space == 0 or any(entry["seq"] == seq for entry in self.unacked):
            return  # plain ACKs need no tracking; a repeated segment is already tracked
        self.unacked.append({"seq": seq, "end": seq_add(seq, space),
                             "flags": flags, "payload": data[0] if data else b""})
        if self.deadline is None:  # the timer always runs for the OLDEST unacked segment
            self.deadline = self.clock() + self.rto

    def _process_ack(self, seg):
        """An ACK is cumulative: it covers everything before its number."""
        if "ACK" not in seg["flags"] or not self.unacked:
            return
        if not seq_leq(seg["ack"], self.snd_nxt):
            return  # acknowledges something we never sent
        before = len(self.unacked)
        self.unacked = [e for e in self.unacked if not seq_leq(e["end"], seg["ack"])]
        if len(self.unacked) < before:  # progress: start the clock again
            self.rto = self.INITIAL_RTO
            self.retries = 0
            self.deadline = self.clock() + self.rto if self.unacked else None

    def _stop_timer(self):
        self.unacked = []
        self.deadline = None

    def time_until_timeout(self):
        """Seconds until the timer fires, or None if it is off."""
        if self.deadline is None:
            return None
        return max(0.0, self.deadline - self.clock())

    def check_timer(self):
        """Called regularly by the server. Return the segments to send again."""

        # 1. Timer is off or deadline has not been reached.
        if self.deadline is None or self.clock() < self.deadline:
            return []

        # 2. Count this retransmission.
        self.retries += 1

        if self.retries > self.MAX_RETRIES:
            self.state = CLOSED
            self._stop_timer()
            return []

        # 3. Double the retransmission timeout, up to MAX_RTO.
        self.rto = min(self.rto * 2, self.MAX_RTO)

        # Schedule the next retransmission.
        self.deadline = self.clock() + self.rto

        # 4. Retransmit the oldest unacknowledged segment.
        oldest = self.unacked[0]

        return [
            (
                oldest["flags"],
                oldest["seq"],
                self.rcv_nxt,
                oldest["payload"]
            )
        ]

