"""Step 5a: a TCP connection that echoes back everything it receives.

It reuses the Connection state machine from step 4 and adds the SENDING side
of TCP: cutting data into segments and keeping our sequence numbers right.
"""
from stack.connection import ESTABLISHED, Connection, seq_add


class EchoConnection(Connection):
    MSS = 536  # most data we put in one segment (the default size every host accepts)

    def make_data_segments(self, data):
    
        segments = []
        for start in range(0, len(data), self.MSS):
            chunk = data[start:start + self.MSS]            
            segments.append(({"PSH","ACK"},  
                             self.snd_nxt,  
                             self.rcv_nxt,  
                             chunk))
            self.snd_nxt = seq_add(self.snd_nxt, len(chunk)) 
        
        return segments
        
    def on_segment(self, seg):
        # A segment can carry data AND a FIN. So we handle them as two steps, the data first,
        # so that our echo goes out before our own FIN.
        if "FIN" in seg["flags"] and seg["payload"]:
            data_part = dict(seg, flags=[f for f in seg["flags"] if f != "FIN"])
            fin_part = dict(seg, seq=seq_add(seg["seq"], len(seg["payload"])), payload=b"")
            return self.on_segment(data_part) + self.on_segment(fin_part)

        # decided BEFORE the state machine runs, because it moves rcv_nxt forward
        takes_data = (self.state == ESTABLISHED and seg["payload"]
                      and seg["seq"] == self.rcv_nxt)
        replies = super().on_segment(seg)
        if takes_data:
            # the echo segments carry the ACK for the data, so no separate plain ACK
            replies = self.make_data_segments(seg["payload"])
        return replies
