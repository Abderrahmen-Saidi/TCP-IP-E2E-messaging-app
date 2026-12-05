"""One TCP connection, seen from the server side: the state machine that
opens and closes it.

States used here (RFC 9293 names):

    LISTEN -> SYN_RECEIVED -> ESTABLISHED -> LAST_ACK -> CLOSED
"""
import random

LISTEN = "LISTEN"
SYN_RECEIVED = "SYN_RECEIVED"
ESTABLISHED = "ESTABLISHED"
LAST_ACK = "LAST_ACK"
CLOSED = "CLOSED"


def seq_add(seq, n):
    """Sequence numbers are 32-bit and wrap around: 0xFFFFFFFF + 1 is 0."""
    return (seq + n) & 0xFFFFFFFF


class Connection:
    def __init__(self, isn=None):
        self.state = LISTEN
        # next sequence number WE will send (starts at our initial sequence number)
        self.snd_nxt = random.getrandbits(32) if isn is None else isn
        # next sequence number we EXPECT from the peer
        self.rcv_nxt = 0

    def on_segment(self, seg):

        seq = seg["seq"]
        ack = seg["ack"]
        flags = seg["flags"]
        payload = seg["payload"]

        outgoing = []

        # Rule 1: RST in any state
        if "RST" in flags:
            self.state = CLOSED
            return []

        # Rule 2: LISTEN + SYN
        if self.state == LISTEN and "SYN" in flags:

            outgoing.append((
                {"SYN", "ACK"},
                self.snd_nxt,
                seq_add(seq, 1)
            ))

            self.snd_nxt = seq_add(self.snd_nxt, 1)
            self.rcv_nxt = seq_add(seq, 1)

            self.state = SYN_RECEIVED

            return outgoing

        # Rule 3: SYN_RECEIVED + the same SYN again
        if self.state == SYN_RECEIVED and "SYN" in flags:
            if seq == seq_add(self.rcv_nxt, -1):
                return [({"SYN", "ACK"}, seq_add(self.snd_nxt, -1), self.rcv_nxt)]
            return []

        # Rule 4: SYN_RECEIVED + correct ACK
        if self.state == SYN_RECEIVED and "ACK" in flags:
            if ack == self.snd_nxt:
                self.state = ESTABLISHED
            return []

        if self.state == ESTABLISHED:

            # Unexpected sequence number
            if seq != self.rcv_nxt:
                return [(
                    {"ACK"},
                    self.snd_nxt,
                    self.rcv_nxt
                )]

            # FIN received in order
            if "FIN" in flags:
                self.rcv_nxt = seq_add(
                    self.rcv_nxt,
                    len(payload) + 1
                )

                outgoing.append((
                    {"FIN", "ACK"},
                    self.snd_nxt,
                    self.rcv_nxt
                ))

                self.snd_nxt = seq_add(self.snd_nxt, 1)
                self.state = LAST_ACK

                return outgoing


            if len(payload) > 0:
                self.rcv_nxt = seq_add(
                    self.rcv_nxt,
                    len(payload)
                )

                outgoing.append((
                    {"ACK"},
                    self.snd_nxt,
                    self.rcv_nxt
                ))

                return outgoing

            return []

        if self.state == LAST_ACK and "ACK" in flags:
            if ack == self.snd_nxt:
                self.state = CLOSED

            return []

        return []
