# TCP/IP Stack in Python

A TCP/IP stack written from scratch in Python, running in user space on Linux. Instead of using the `socket()` API, the program reads raw IP packets from a virtual network interface and does the rest itself: parsing headers, checking checksums, building replies, running its own TCP state machine, recovering from lost packets and never sending more than the receiver can take.

It answers `ping`, echoes UDP datagrams, and serves real TCP connections coming from the Linux kernel: handshake, data in both directions, retransmission when packets are lost, and a clean close. The goal is an end-to-end encrypted messenger running on top of it.

I build the stack to understand what really happens inside the packets I normally only configure (OSPF, IPsec, VLANs in my other projects), and I compare the results with `tcpdump` and the real Linux network stack.

![ping answered by my stack, confirmed with tcpdump](docs/icmp-ping.png)

## Roadmap

| Step | What | Status |
|---|---|---|
| 1 | TUN device and packet dissector (IPv4, ICMP, UDP, TCP) | Done |
| 2 | ICMP responder: `ping` is answered by my code | Done |
| 3 | UDP echo server | Done |
| 4 | TCP handshake and teardown (state machine) | Done |
| 5a | TCP echo: sending data back in segments | Done |
| 5b | Retransmission timer and recovery from packet loss | Done |
| 6a | Flow control: respect the receiver's window | Done |
| 6b | Congestion control: slow start and congestion avoidance | Next |
| 7 | Messaging app on top of the stack, with end-to-end encryption | Planned |

## How it works

### The TUN device

A TUN device is a virtual network interface. Normally the kernel handles every packet. With TUN, the kernel hands the packets for that interface to my program instead, one raw IP packet per read.

`setup.sh` gives the kernel the address `10.0.0.1` on `tun0`. Nobody owns `10.0.0.2`, so anything sent there arrives in my program, which plays the host `10.0.0.2`. TUN works at layer 3 (IP packets). TAP would give Ethernet frames and need ARP too, so I started with TUN.

### Reading packets (Step 1)

Headers nest inside each other:

```
+-----------+-----------------+----------------+
| IP header | ICMP/UDP/TCP    | payload        |
| (20+ B)   | header          |                |
+-----------+-----------------+----------------+
```

The IP header says which protocol follows (1 = ICMP, 6 = TCP, 17 = UDP). Its length is not fixed: the IHL field counts it in 4-byte units, so IP options make it longer. I saw this in a capture, an IGMP packet with `ihl: 24`. Assuming 20 bytes would have started reading the payload 4 bytes too early. TCP headers work the same way.

Fields are big-endian ("network byte order") while my CPU is little-endian, so every `struct` format starts with `!`.

IP, ICMP, UDP and TCP use the same checksum (RFC 1071): add the data as 16-bit words, fold the carry back in, flip the bits. The receiver adds everything up including the checksum field, and a correct packet gives 0. UDP and TCP headers contain no IP addresses, so their checksum also covers a pseudo header (source IP, destination IP, protocol, length) that is never sent. This is why `build_udp` and `build_tcp` need the IPs as arguments, and a test shows the effect: the same segment verifies with the right addresses and fails with different ones.

### Answering a ping (Step 2)

For an echo request sent to `10.0.0.2`, `responder.py` checks the IP and ICMP checksums, builds an echo reply with the same id, sequence number and payload, recomputes the ICMP checksum (changing the type changes it), wraps it in a new IP header with the addresses swapped, and writes it back to `tun0`. Corrupted packets are dropped.

```mermaid
sequenceDiagram
    participant P as ping (kernel)
    participant T as tun0
    participant S as responder.py
    P->>T: ICMP echo request to 10.0.0.2
    T->>S: raw IP packet
    S->>S: parse, check checksums, build reply
    S->>T: raw IP packet
    T->>P: ICMP echo reply
```

### UDP echo (Step 3)

`udp_echo.py` sends back whatever arrives on UDP port 7. The new part is `build_udp`: an 8-byte header (ports, length, checksum) plus the payload. UDP has one special rule: a checksum of 0 means "no checksum", so a real checksum that works out to 0 is sent as `0xFFFF`. A test covers that case.

### TCP connections (Step 4)

TCP keeps state, and both sides agree on sequence numbers in a handshake. `stack/connection.py` is the state machine for one connection, seen from the server:

```
client                          my stack
  |--- SYN  seq=500 ----------->|   LISTEN -> SYN_RECEIVED
  |<-- SYN+ACK seq=1000 ack=501-|
  |--- ACK  ack=1001 ---------->|   -> ESTABLISHED
  |        ... data ...         |
  |--- FIN  seq=501 ----------->|
  |<-- FIN+ACK seq=1001 ack=502-|   -> LAST_ACK
  |--- ACK  ack=1002 ---------->|   -> CLOSED
```

```mermaid
stateDiagram-v2
    [*] --> LISTEN
    LISTEN --> SYN_RECEIVED: SYN in, SYN-ACK out
    SYN_RECEIVED --> ESTABLISHED: ACK in
    ESTABLISHED --> LAST_ACK: FIN in, FIN-ACK out
    LAST_ACK --> CLOSED: ACK in
    CLOSED --> [*]
```

- The ACK number means "the next byte I expect from you". A SYN and a FIN each use up one sequence number, so a SYN with `seq=500` is acknowledged with `ack=501`.
- Sequence numbers are 32 bits and wrap around, so every addition goes through `seq_add`.
- A RST from the peer closes the connection from any state.
- A segment that belongs to no connection, such as a SYN to a closed port, gets a RST (RFC 9293), and the Linux client reports "connection refused".

### Sending data back (Step 5a)

`stack/echo_connection.py` adds the sending side. Data received in order is echoed back. Sequence numbers count bytes, so the data is cut into segments of at most 536 bytes (the default size every host accepts), and each segment starts exactly where the previous one ended. The echo segments also carry the acknowledgement for the data, so no separate ACK is needed.

One detail that matters: the Linux client can put its FIN on the last data segment. The data has to be handled first, otherwise the FIN would go out ahead of the echoed bytes.

### Surviving packet loss (Step 5b)

Until now a lost segment was simply gone: the stack sent it and forgot it. `stack/reliable_connection.py` fixes that:

- every segment that uses sequence numbers (the SYN-ACK, echoed data, the FIN) is kept in an `unacked` list until it is acknowledged; ACKs are cumulative, so one ACK can clear several segments
- a timer runs for the oldest unacknowledged segment; when it expires, that segment is sent again
- the wait starts at 0.5 s and doubles after every resend, up to 8 s, so a struggling path is not flooded
- after 8 resends of the same segment the peer is assumed gone and the connection is closed

To test this, the server has a `--loss` option that drops a share of the packets in both directions on purpose. The unit tests use a fake clock, so each timer behavior can be checked exactly.

### Not sending more than the receiver can take (Step 6a)

Every ACK carries a window: how many more bytes the receiver has room for. Until now the echo went out immediately, whatever the window said. `stack/flow_connection.py` queues the data and releases it only as far as the window allows, so the bytes in flight (sent, not yet acknowledged) never exceed the peer's window. When the window closes completely, one byte is sent as a probe. The retransmission timer protects the probe, so a lost window update cannot leave the connection waiting forever. A FIN that arrives while echo data is still queued is held back, so it still goes out after the last data byte.

To test this, `slow_reader_check.py` sends 150,000 bytes and then does not read the echo for three seconds. That test found two bugs that no unit test had caught:

- when the client's window was full there was no echo segment to carry the ACK for its data, so no ACK was sent at all, and the client stalled while sending
- plain ACKs went out with a sequence number one past the end of the client's window, and Linux discards a segment outside its window, ACK included

Both are fixed, and each has a test now.

## Results

### Step 1: packet dissector

`dissector.py` prints one line per packet and checks every checksum. I started it, then sent a ping, a UDP datagram and a TCP connection attempt to `10.0.0.2` from another terminal (`ping -c 1 10.0.0.2`, `echo hello | nc -u -w1 10.0.0.2 5000`, `nc -w 2 10.0.0.2 80`):

```
Listening on tun0... (Ctrl+C to stop)
10.0.0.1 > 10.0.0.2 ttl=64 len=84 ip-csum=ok | ICMP type=8 code=0 csum=ok id=50379 seq=1
10.0.0.1 > 10.0.0.2 ttl=64 len=34 ip-csum=ok | UDP 49215 > 5000 len=6 csum=ok
10.0.0.1 > 10.0.0.2 ttl=64 len=60 ip-csum=ok | TCP 51088 > 80 flags=SYN seq=1681256843 ack=0 win=64240 len=0 csum=ok
10.0.0.1 > 10.0.0.2 ttl=64 len=60 ip-csum=ok | TCP 51088 > 80 flags=SYN seq=1681256843 ack=0 win=64240 len=0 csum=ok
```

Nothing answers yet, so the ping shows 100% loss. The SYN appears twice with the same sequence number: with no answer, the Linux client sends it again. That is TCP retransmission, which Step 5b implements on the server side.

### Step 2: ping answered by my code

`responder.py` running, `ping -c 3 10.0.0.2` in another terminal:

```
64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=8.79 ms
64 bytes from 10.0.0.2: icmp_seq=2 ttl=64 time=0.407 ms
64 bytes from 10.0.0.2: icmp_seq=3 ttl=64 time=0.156 ms

3 packets transmitted, 3 received, 0% packet loss
```

`tcpdump -i tun0 -n` at the same time, as an independent check:

```
IP 10.0.0.1 > 10.0.0.2: ICMP echo request, id 14509, seq 1, length 64
IP 10.0.0.2 > 10.0.0.1: ICMP echo reply, id 14509, seq 1, length 64
IP 10.0.0.1 > 10.0.0.2: ICMP echo request, id 14509, seq 2, length 64
IP 10.0.0.2 > 10.0.0.1: ICMP echo reply, id 14509, seq 2, length 64
IP 10.0.0.1 > 10.0.0.2: ICMP echo request, id 14509, seq 3, length 64
IP 10.0.0.2 > 10.0.0.1: ICMP echo reply, id 14509, seq 3, length 64
```

### Step 3: UDP echo

![UDP echo with tcpdump](docs/step3-udp-echo.png)

`udp_echo.py` running, a message sent with `nc`, and `tcpdump -i tun0 -n udp` watching:

```
$ echo Hello World | nc -u -w1 10.0.0.2 7
Hello World
```

```
IP 10.0.0.1.40279 > 10.0.0.2.7: UDP, length 12
IP 10.0.0.2.7 > 10.0.0.1.40279: UDP, length 12
```

The server printed `reply #1 sent`. Request and reply have the same length, and the reply leaves from port 7 and goes back to the client's port.

### Step 4: TCP handshake and teardown

![TCP handshake, close and refused connection](docs/step4-handshake-close-refused.png)

With `tcp_server.py` running, `nc -v 10.0.0.2 7` connects and Ctrl+C closes it. Then `nc -v 10.0.0.2 81`, where nothing listens:

```
$ nc -v 10.0.0.2 7
Connection to 10.0.0.2 7 port [tcp/echo] succeeded!
^C
$ nc -v 10.0.0.2 81
nc: connect to 10.0.0.2 port 81 (tcp) failed: Connection refused
```

The server prints each state change of the connection:

```
10.0.0.2: ping, UDP echo on 7, TCP connections on 7... (Ctrl+C to stop)
10.0.0.1:53846  LISTEN -> SYN_RECEIVED
10.0.0.1:53846  SYN_RECEIVED -> ESTABLISHED
10.0.0.1:53846  ESTABLISHED -> LAST_ACK
10.0.0.1:53846  LAST_ACK -> CLOSED
```

`tcpdump -i tun0 -n tcp` shows the handshake, the close and the refused connection:

```
IP 10.0.0.1.53846 > 10.0.0.2.7: Flags [S], seq 3183866675, win 64240, options [mss 1460,sackOK,TS val 4118542129 ecr 0,nop,wscale 10], length 0
IP 10.0.0.2.7 > 10.0.0.1.53846: Flags [S.], seq 3314668197, ack 3183866676, win 65535, length 0
IP 10.0.0.1.53846 > 10.0.0.2.7: Flags [.], ack 1, win 64240, length 0
IP 10.0.0.1.53846 > 10.0.0.2.7: Flags [F.], seq 1, ack 1, win 64240, length 0
IP 10.0.0.2.7 > 10.0.0.1.53846: Flags [F.], seq 1, ack 2, win 65535, length 0
IP 10.0.0.1.53846 > 10.0.0.2.7: Flags [.], ack 2, win 64239, length 0
IP 10.0.0.1.41348 > 10.0.0.2.81: Flags [S], seq 435822965, win 64240, options [mss 1460,sackOK,TS val 1766037888 ecr 0,nop,wscale 10], length 0
IP 10.0.0.2.81 > 10.0.0.1.41348: Flags [R.], seq 0, ack 435822966, win 65535, length 0
```

Things to notice:

- My SYN-ACK acknowledges 3183866676, the client's sequence number plus one, because a SYN uses up one sequence number. The FIN is acknowledged the same way (`ack 2`).
- The client's SYN carries options (MSS, SACK, timestamps, window scaling) and my SYN-ACK carries none, so the connection runs without them and the window stays within 65535.
- The SYN to port 81 is answered with a RST that acknowledges the SYN, which is why `nc` reports "Connection refused".

### Step 5a: TCP echo

![TCP echo cut into 536-byte segments](docs/step5a-segments.png)

`python3 echo_check.py 2000` sends 2,000 random bytes and checks that the same bytes come back, while `tcpdump -i tun0 -n tcp port 7` watches (the three handshake lines are left out):

```
$ python3 echo_check.py 2000
sent 2000 bytes, got 2000 back, identical: True, took 0.01s
```

```
IP 10.0.0.1.43370 > 10.0.0.2.7: Flags [.], seq 1:537, ack 1, win 64240, length 536
IP 10.0.0.1.43370 > 10.0.0.2.7: Flags [.], seq 537:1073, ack 1, win 64240, length 536
IP 10.0.0.1.43370 > 10.0.0.2.7: Flags [.], seq 1073:1609, ack 1, win 64240, length 536
IP 10.0.0.1.43370 > 10.0.0.2.7: Flags [P.], seq 1609:2001, ack 1, win 64240, length 392
IP 10.0.0.2.7 > 10.0.0.1.43370: Flags [P.], seq 1:537, ack 537, win 65535, length 536
IP 10.0.0.1.43370 > 10.0.0.2.7: Flags [.], ack 537, win 63784, length 0
IP 10.0.0.2.7 > 10.0.0.1.43370: Flags [P.], seq 537:1073, ack 1073, win 65535, length 536
IP 10.0.0.1.43370 > 10.0.0.2.7: Flags [.], ack 1073, win 63784, length 0
IP 10.0.0.2.7 > 10.0.0.1.43370: Flags [P.], seq 1073:1609, ack 1609, win 65535, length 536
IP 10.0.0.1.43370 > 10.0.0.2.7: Flags [.], ack 1609, win 63784, length 0
IP 10.0.0.2.7 > 10.0.0.1.43370: Flags [P.], seq 1609:2001, ack 2001, win 65535, length 392
IP 10.0.0.1.43370 > 10.0.0.2.7: Flags [.], ack 2001, win 63784, length 0
IP 10.0.0.1.43370 > 10.0.0.2.7: Flags [F.], seq 2001, ack 2001, win 63784, length 0
IP 10.0.0.2.7 > 10.0.0.1.43370: Flags [F.], seq 2001, ack 2002, win 65535, length 0
IP 10.0.0.1.43370 > 10.0.0.2.7: Flags [.], ack 2002, win 63784, length 0
```

The data is cut into segments of at most 536 bytes in both directions (536 + 536 + 536 + 392 = 2000), because my SYN-ACK carries no MSS option and the client falls back to the default. Each echo segment starts where the previous one ended, and its `ack` field acknowledges the client data it answers.

### Step 5b: packet loss

![Echo with 10% packet loss](docs/step5b-loss-recovery.png)

The server started with `--loss 0.1 --seed 3` drops one packet in ten, in both directions. `echo_check.py` sends 20,000 bytes through it:

```
$ python3 echo_check.py 20000
sent 20000 bytes, got 20000 back, identical: True, took 2.02s
```

Every `sending ... again` line is the timer resending a segment that was never acknowledged:

```
$ python3 tcp_server.py --loss 0.1 --seed 3
10.0.0.2: ping, UDP echo on 7, TCP connections on 7, dropping 10% of packets... (Ctrl+C to stop)
10.0.0.1:42292  LISTEN -> SYN_RECEIVED
10.0.0.1:42292  SYN_RECEIVED -> ESTABLISHED
10.0.0.1:42292  sending seq=3751080117 again
10.0.0.1:42292  sending seq=3751083333 again
10.0.0.1:42292  sending seq=3751086549 again
10.0.0.1:42292  sending seq=3751088157 again
10.0.0.1:42292  ESTABLISHED -> LAST_ACK
10.0.0.1:42292  LAST_ACK -> CLOSED
```

At 20% loss a 1000-byte echo took 1.06 s, but a 20,000-byte transfer ran into my client's 60 second timeout. Nothing was broken: both sides back off exponentially, and with one packet in five lost in each direction a single segment can fail several times in a row.

### Step 6a: flow control

![Slow reader with flow control](docs/step6a-slow-reader.png)

`slow_reader_check.py` sends 150,000 bytes to the echo server, waits 3 seconds without reading anything, then reads the echo back:

```
$ python3 slow_reader_check.py 150000 3
sent 150000 bytes after 0.02s, now not reading for 3.0s
read 150000 bytes back, identical: True, total 3.5s
```

The server log of the same run:

```
10.0.0.2: ping, UDP echo on 7, TCP connections on 7... (Ctrl+C to stop)
10.0.0.1:42630  LISTEN -> SYN_RECEIVED
10.0.0.1:42630  SYN_RECEIVED -> ESTABLISHED
10.0.0.1:42630  sending seq=1983364822 again
10.0.0.1:42630  sending seq=1983364822 again
10.0.0.1:42630  sending seq=1983364822 again
10.0.0.1:42630  ESTABLISHED -> LAST_ACK
10.0.0.1:42630  LAST_ACK -> CLOSED
```

While the client was not reading, its receive window filled up and closed, and the rest of the echo waited in the queue instead of being thrown at it. The three identical `sending seq=1983364822 again` lines are one segment: the one-byte window probe, sent again by the retransmission timer with a growing wait while the window stayed at 0. When the client started reading, the window reopened and the queued echo was released. The total of 3.5 s is the 3 s wait plus about half a second to read 150,000 bytes.

## Usage

Needs Linux with TUN support (I use an Ubuntu VM), Python 3 and `tcpdump`. No extra Python packages.

```bash
./setup.sh                   # create tun0 (10.0.0.1/24); run again after every reboot
python3 -m unittest -v       # run the tests

python3 dissector.py         # step 1: decode packets arriving on tun0
python3 responder.py         # step 2: answer ping
python3 udp_echo.py          # step 3: ping + UDP echo on port 7
python3 tcp_server.py        # steps 4-5: ping + UDP echo + TCP echo on port 7
python3 tcp_server.py --loss 0.1 --seed 3     # the same, dropping 10% of packets
```

Then, from another terminal:

```bash
ping -c 3 10.0.0.2
echo hello | nc -u -w1 10.0.0.2 7       # UDP echo
nc -v 10.0.0.2 7                        # TCP connection (Ctrl+C closes it)
python3 echo_check.py 20000             # send 20000 random bytes over TCP, check they come back
python3 slow_reader_check.py 150000 3   # send 150000 bytes, do not read for 3 s, then read the echo
```

Only one of the servers can use `tun0` at a time. To watch the traffic, use `sudo tcpdump -i tun0 -n` in a third terminal.

## Project structure

```
.
├── stack/                      the library, grows with each step
│   ├── tun.py                  opens the TUN device
│   ├── checksum.py             Internet checksum and pseudo-header checksum
│   ├── ipv4.py                 parse_ipv4, build_ipv4
│   ├── icmp.py                 parse_icmp, make_echo_reply
│   ├── udp.py                  parse_udp, build_udp
│   ├── tcp.py                  parse_tcp, build_tcp
│   ├── connection.py           TCP state machine for one connection (step 4)
│   ├── echo_connection.py      echoes data back in segments (step 5a)
│   ├── reliable_connection.py  retransmission timer (step 5b)
│   └── flow_connection.py      respects the peer's window (step 6a)
├── dissector.py                step 1
├── responder.py                step 2
├── udp_echo.py                 step 3
├── tcp_server.py               steps 4 and 5: TCP server, --loss option
├── echo_check.py               test client: sends data, checks the echo
├── slow_reader_check.py        test client: sends data, reads the echo late
├── tests/                      unit tests
├── docs/                       screenshots
└── setup.sh                    creates tun0
```

## Testing

The tests check the checksum against the RFC 1071 example, parsers against known packets, build-and-parse round trips, the UDP zero-checksum rule, the pseudo header, and the TCP state machine including sequence number wraparound. The servers are tested on bad input: corrupted packets, other hosts, other ports and garbage.

The newer tests cover the sending side: data cut into the right segments, the FIN arriving together with data, the retransmission timer with a fake clock (before the timeout, after it, doubling, giving up, ACKs restarting it), and a simulated link that loses 40% of the segments and still delivers everything in order. UDP and TCP known-answer bytes were generated with Scapy.

Flow control is tested with queued data released as the window opens, a closed window with its one-byte probe, a FIN that waits for the echo, and the two bugs described in Step 6a.

The server logic is plain functions that take bytes and return bytes, so it is tested without a TUN device. The live checks are `ping`, `nc`, `echo_check.py` and `tcpdump`.

## Problems I ran into

- **`NameError` in `build_udp`.** I copied the IPv4 header code. A UDP header is only four fields, and its checksum also covers the IP addresses through the pseudo header.
- **`IndentationError` in the state machine.** Two test files could not import it, so only 42 of 65 tests ran. The count in the test output pointed me to the problem.
- **`TabError`.** My editor mixed tabs and spaces. I now check with `grep -rnP '\t' --include='*.py' .` and the editor inserts spaces.
- **`seq_add(a + b)` instead of `seq_add(a, b)`.** The function takes two separate arguments and does the addition, with the wraparound, itself.
- **`PermissionError` opening `tun0`.** The interface disappears when the VM restarts. Running `./setup.sh` first fixes it.
- **A 20,000-byte transfer timing out at 20% loss.** Slow, not broken: see Step 5b above.
- **The slow-reader test hanging.** `slow_reader_check.py` died with a `TimeoutError` inside `sendall` while the server resent one segment over and over. Two causes, both in Step 6a: no ACK when no echo could carry it, and plain ACKs outside the client's window.

## What I learned

- A header's length is not fixed. I saw an IGMP packet with `ihl: 24`, so the parsers read the length from the packet instead of assuming 20 bytes.
- `ping` showed 100% loss until the responder built the reply and recomputed the checksums.
- A SYN or a FIN uses up one sequence number, so a SYN with `seq=500` is acknowledged with `ack=501`.
- Reliability is a copy plus a timer: keep each segment until it is acknowledged, and send it again if no ACK arrives in time. Doubling the wait is what keeps a struggling network from being flooded.
- Under heavy loss, delays are unpredictable because both sides back off exponentially. One run finished in about a second, another hit a 60 second timeout.
- `tcpdump` is a good independent check: what it showed matched what my programs logged.
- A segment is only accepted if its sequence number is inside the receiver's window, and that includes plain ACKs. Mine went out one byte too far and were silently thrown away.
- Two sides can wait for each other: the client could not read until its `sendall` finished, and `sendall` could not finish until I acknowledged its data. Unit tests did not show this, a real client with a slow reader did.
