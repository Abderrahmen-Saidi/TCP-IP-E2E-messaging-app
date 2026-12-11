"""Step 6a: flow control.

Until now we sent echoed data immediately, however much of it there was. The
receiver only has room for so much: its "window" field says how many bytes it
can take beyond what it has acknowledged. Here the data waits in a queue and is
released only as the window allows.
"""
import time

from stack.connection import ESTABLISHED, seq_add
from stack.reliable_connection import ReliableConnection


class FlowControlConnection(ReliableConnection):
    def __init__(self, isn=None, clock=time.monotonic):
        super().__init__(isn, clock)
        self.send_queue = b""      # data waiting for room in the peer's window
        self.peer_window = 65535   # how many bytes the peer says it has room for
        self.held_fin = None       # a FIN that arrived while our echo was still queued

    @property
    def bytes_in_flight(self):
        """Data bytes sent but not yet acknowledged (SYN and FIN are not counted)."""
        return sum(len(entry["payload"]) for entry in self.unacked)

    def flush(self):
        """Release as much queued data as the peer's window allows."""
        
        # Only send data when established and the queue is not empty
        if self.state != "ESTABLISHED" or not self.send_queue:
            return []    
        
        # Calculate available room in the peer's window
        room = max(0, self.peer_window - self.bytes_in_flight)
	
	
	# Window probe		
        if room == 0 and self.bytes_in_flight == 0:
            room = 1
        
        # Split the data into segments and return them
        chunk = self.send_queue[:room]
        self.send_queue = self.send_queue[room:]
        return super().make_data_segments(chunk)
        
     
    def make_data_segments(self, data):
        """Step 5a asked for segments right away. Now data first joins the queue."""
        self.send_queue += data
        return self.flush()

    def on_segment(self, seg):
        flags = seg["flags"]
        if "window" in seg and ("ACK" in flags or "SYN" in flags):
            self.peer_window = seg["window"]
        if self.peer_window == 0 and self.unacked:
            self.retries = 0  # a peer that answers with window 0 is alive, just full

        if "FIN" in flags and self.send_queue:
            self.held_fin = seg  # our echo must go out before our own FIN; handle it later
            return []

        received_before = self.rcv_nxt
        replies = super().on_segment(seg) + self._release()
        replies = [self._keep_ack_inside_window(reply) for reply in replies]
        
        ''' The echo normally carries the ACK for the data it answers. If new data
        arrived but no echo could be sent (the peer's window is full), send a plain
        ACK. Otherwise the peer never learns its data arrived, and both sides wait.'''
        
        if self.rcv_nxt != received_before and not any(r[2] == self.rcv_nxt for r in replies):
            replies.append(self._keep_ack_inside_window(({"ACK"}, self.snd_nxt, self.rcv_nxt)))
        return replies

    def _keep_ack_inside_window(self, reply):
        """A plain ACK must not start beyond the peer's window."""
        flags, seq, ack, *data = reply
        if data or flags != {"ACK"}:
            return reply
        oldest = self.unacked[0]["seq"] if self.unacked else self.snd_nxt
        if (self.snd_nxt - oldest) & 0xFFFFFFFF > self.peer_window:
            seq = seq_add(oldest, self.peer_window)
        return (flags, seq, ack)


    def _release(self):
        """Send what the window now allows, then deal with a FIN that was held back."""
        segments = self.flush()
        for segment in segments:
            self._track(segment)
        if self.held_fin is not None and not self.send_queue:
            fin, self.held_fin = self.held_fin, None
            segments += self.on_segment(fin)
        return segments
