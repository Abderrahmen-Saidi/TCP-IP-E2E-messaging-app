# TCP/IP Stack in Python

A TCP/IP stack written from scratch in Python, running in user space on Linux. Instead of using the `socket()` API, the program reads raw IP packets from a virtual network interface and does the rest itself: parsing headers, checking checksums, building replies, running its own TCP state machine and recovering from lost packets.

It answers `ping`, echoes UDP datagrams, and serves real TCP connections coming from the Linux kernel: handshake, data in both directions, retransmission when packets are lost, and a clean close. The goal is an end-to-end encrypted messenger running on top of it.

I build the stack to understand what really happens inside the packets I normally only configure (OSPF, IPsec, VLANs in my other projects), and I check every step against `tcpdump` and the real Linux network stack.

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
| 6a | Flow control: respect the receiver's window | Next |
| 6b | Congestion control: slow start and congestion avoidance | Planned |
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

One detail that matters: the Linux client can put its FIN on the last data segment. The data has to be handled first, otherwise my FIN would jump ahead of the echoed bytes.

![TCP echo working](docs/tcp-echo.png)

### Surviving packet loss (Step 5b)

Until now a lost segment was simply gone: the stack sent it and forgot it. `stack/reliable_connection.py` fixes that:

- every segment that uses sequence numbers (the SYN-ACK, echoed data, the FIN) is kept in an `unacked` list until it is acknowledged; ACKs are cumulative, so one ACK can clear several segments
- a timer runs for the oldest unacknowledged segment; when it expires, that segment is sent again
- the wait starts at 0.5 s and doubles after every resend, up to 8 s, so a struggling path is not flooded
- after 8 resends of the same segment the peer is assumed gone and the connection is closed

To test this I added `--loss` to the server, which drops a share of the packets in both directions on purpose. The unit tests use a fake clock, so each timer behavior can be checked exactly.

## Results

### Step 1: packet dissector

`dissector.py` prints one line per packet and checks every checksum. A ping from the kernel looks like this, and I compare it with `tcpdump -i tun0 -n` running next to it:

```
10.0.0.1 > 10.0.0.2 ttl=64 len=84 ip-csum=ok | ICMP type=8 code=0 csum=ok id=14509 seq=1
```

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

`udp_echo.py` running, two messages sent with `nc`:

```
$ echo hello | nc -u -w1 10.0.0.2 7
hello
$ echo hello world | nc -u -w1 10.0.0.2 7
hello world
```

The server printed one line per reply:

```
10.0.0.2: answering ping and echoing UDP port 7... (Ctrl+C to stop)
reply #1 sent
reply #2 sent
```

### Step 4: TCP handshake and teardown

With `tcp_server.py` running, `nc -v 10.0.0.2 7` connects. The server prints each state change of the connection:

```
10.0.0.1:<port>  LISTEN -> SYN_RECEIVED
10.0.0.1:<port>  SYN_RECEIVED -> ESTABLISHED
10.0.0.1:<port>  ESTABLISHED -> LAST_ACK
10.0.0.1:<port>  LAST_ACK -> CLOSED
```

The last two lines appear when the client closes the connection with Ctrl+C. In `tcpdump` the handshake shows as `[S]`, `[S.]`, `[.]` and the close as `[F.]`, `[F.]`, `[.]`. `nc -v 10.0.0.2 81` is refused: nothing listens on port 81, so the stack answers the SYN with a RST.

### Step 5a: TCP echo

`echo hello | nc -N -w2 10.0.0.2 7` prints `hello` back. `python3 echo_check.py 20000` sends 20,000 random bytes and prints `identical: True` when exactly the same bytes come back.

### Step 5b: packet loss

The server started with `--loss 0.2`, so one packet in five is dropped. Every `sending ... again` line is the timer resending a segment that was never acknowledged, including the SYN-ACK of the handshake:

```
$ python3 tcp_server.py --loss 0.2
10.0.0.2: ping, UDP echo on 7, TCP connections on 7, dropping 20% of packets... (Ctrl+C to stop)
10.0.0.1:60220  LISTEN -> SYN_RECEIVED
10.0.0.1:60220  sending seq=1990216695 again
10.0.0.1:60220  SYN_RECEIVED -> ESTABLISHED
10.0.0.1:60220  sending seq=1990218840 again
10.0.0.1:60220  sending seq=1990219912 again
10.0.0.1:60220  sending seq=1990220984 again
10.0.0.1:60220  sending seq=1990221520 again
10.0.0.1:60220  ESTABLISHED -> LAST_ACK
10.0.0.1:60220  LAST_ACK -> CLOSED
```

And from the client side, at the same loss rate:

```
$ python3 echo_check.py 1000
sent 1000 bytes, got 1000 back, identical: True, took 1.06s
```

A 20,000-byte transfer at 20% loss ran into my client's 60 second timeout. Nothing was broken: both sides back off exponentially, and with one packet in five lost in each direction a single segment can fail several times in a row.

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
│   └── reliable_connection.py  retransmission timer (step 5b)
├── dissector.py                step 1
├── responder.py                step 2
├── udp_echo.py                 step 3
├── tcp_server.py               steps 4 and 5: TCP server, --loss option
├── echo_check.py               test client: sends data, checks the echo
├── tests/                      unit tests
├── docs/                       screenshots
└── setup.sh                    creates tun0
```

## Testing

The tests check the checksum against the RFC 1071 example, parsers against known packets, build-and-parse round trips, the UDP zero-checksum rule, the pseudo header, and the TCP state machine including sequence number wraparound. The servers are tested on bad input: corrupted packets, other hosts, other ports and garbage.

The newer tests cover the sending side: data cut into the right segments, the FIN arriving together with data, the retransmission timer with a fake clock (before the timeout, after it, doubling, giving up, ACKs restarting it), and a simulated link that loses 40% of the segments and still delivers everything in order. UDP and TCP known-answer bytes were generated with Scapy.

The server logic is plain functions that take bytes and return bytes, so it is tested without a TUN device. The live checks are `ping`, `nc`, `echo_check.py` and `tcpdump`.

## Problems I ran into

- **`NameError` in `build_udp`.** I copied the IPv4 header code. A UDP header is only four fields, and its checksum also covers the IP addresses through the pseudo header.
- **`IndentationError` in the state machine.** Two test files could not import it, so only 42 of 65 tests ran. The count in the test output pointed me to the problem.
- **`TabError`.** My editor mixed tabs and spaces. I now check with `grep -rnP '\t' --include='*.py' .` and the editor inserts spaces.
- **`seq_add(a + b)` instead of `seq_add(a, b)`.** The function takes two separate arguments and does the addition, with the wraparound, itself.
- **`PermissionError` opening `tun0`.** The interface disappears when the VM restarts. Running `./setup.sh` first fixes it.
- **A 20,000-byte transfer timing out at 20% loss.** Slow, not broken: see Step 5b above.

## What I learned

- A header's length is not fixed. I saw an IGMP packet with `ihl: 24`, so the parsers read the length from the packet instead of assuming 20 bytes.
- `ping` showed 100% loss until my code built the reply itself and recomputed the checksums.
- A SYN or a FIN uses up one sequence number, so a SYN with `seq=500` is acknowledged with `ack=501`.
- Reliability is a copy plus a timer: keep each segment until it is acknowledged, and send it again if no ACK arrives in time. Doubling the wait is what keeps a struggling network from being flooded.
- Under heavy loss, delays are unpredictable because both sides back off exponentially. One run finished in about a second, another hit a 60 second timeout.
- `tcpdump` is a good independent check: what it showed matched what my programs logged.
