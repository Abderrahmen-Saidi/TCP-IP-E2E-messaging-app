# TCP/IP Stack in Python

A TCP/IP stack written from scratch in Python, running in user space on Linux. Instead of using the `socket()` API, the program reads raw IP packets from a virtual network interface and does the rest itself: parsing headers, checking checksums, building replies and running its own TCP state machine.

So far it answers `ping`, echoes UDP datagrams, and accepts and closes real TCP connections coming from the Linux kernel. The goal is an end-to-end encrypted messenger running on top of it.

I build the stack to understand what actually happens inside the packets I normally only configure (OSPF, IPsec, VLANs in my other projects), and I check every step against `tcpdump` and the real Linux network stack.

![ping answered by my stack, confirmed with tcpdump](docs/icmp-ping.png)

## Roadmap

| Step | What | Status |
|---|---|---|
| 1 | TUN device and packet dissector (IPv4, ICMP, UDP, TCP) | Done |
| 2 | ICMP responder: `ping` is answered by my code | Done |
| 3 | UDP echo server | Done |
| 4 | TCP handshake and teardown (state machine) | Done |
| 5a | TCP echo: sending data back in segments | Next |
| 5b | Retransmission and recovery from packet loss | Planned |
| 6 | Flow control and basic congestion control | Planned |
| 7 | Messaging app on top of the stack, with end-to-end encryption | Planned |

## How it works

### The TUN device

A TUN device is a virtual network interface. Normally the kernel handles every packet. With TUN, the kernel hands the packets for that interface to my program instead, one raw IP packet per read.

`setup.sh` gives the kernel the address `10.0.0.1` on `tun0`. Nobody owns `10.0.0.2`, so anything sent there arrives in my program, which plays the host `10.0.0.2`. TUN works at layer 3 (IP packets). TAP would give Ethernet frames and need ARP too, so I started with TUN.

### Reading packets

Headers nest inside each other:

```
+-----------+-----------------+----------------+
| IP header | ICMP/UDP/TCP    | payload        |
| (20+ B)   | header          |                |
+-----------+-----------------+----------------+
```

The IP header says which protocol follows (1 = ICMP, 6 = TCP, 17 = UDP). Its length is not fixed: the IHL field counts it in 4-byte units, so IP options make it longer. I saw this in a capture, an IGMP packet with `ihl: 24`. Assuming 20 bytes would have started reading the payload 4 bytes too early. TCP headers work the same way.

Fields are big-endian ("network byte order") while my CPU is little-endian, so every `struct` format starts with `!`.

### Checksums

IP, ICMP, UDP and TCP use the same checksum (RFC 1071): add the data as 16-bit words, fold the carry back in, flip the bits. The sender puts the result in the packet. The receiver adds everything up including the checksum field, and a correct packet gives 0.

UDP and TCP headers contain no IP addresses, so their checksum also covers a pseudo header (source IP, destination IP, protocol, length) that is never sent. The receiver rebuilds it from the IP header. This is why `build_udp` and `build_tcp` need the IPs as arguments, and a test shows the effect: the same segment verifies with the right addresses and fails with different ones.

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
- For now the server acknowledges incoming data and throws it away.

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

The last two lines appear when the client closes the connection with Ctrl+C. In `tcpdump` the handshake shows as `[S]`, `[S.]`, `[.]` and the close as `[F.]`, `[F.]`, `[.]`.

`nc -v 10.0.0.2 81` is refused: nothing listens on port 81, so the stack answers the SYN with a RST.

## Usage

Needs Linux with TUN support (I use an Ubuntu VM), Python 3 and `tcpdump`. No extra Python packages.

```bash
./setup.sh                   # create tun0 (10.0.0.1/24); run again after every reboot
python3 -m unittest -v       # run the tests

python3 dissector.py         # step 1: decode packets arriving on tun0
python3 responder.py         # step 2: answer ping
python3 udp_echo.py          # step 3: ping + UDP echo on port 7
python3 tcp_server.py        # step 4: ping + UDP echo + TCP connections on port 7
```

Then, from another terminal:

```bash
ping -c 3 10.0.0.2
echo hello | nc -u -w1 10.0.0.2 7       # UDP echo
nc -v 10.0.0.2 7                        # TCP connection (Ctrl+C closes it)
```

Only one of the programs can use `tun0` at a time. To watch the traffic, use `sudo tcpdump -i tun0 -n` in a third terminal.

## Project structure

```
.
├── stack/                 the library, grows with each step
│   ├── tun.py             opens the TUN device
│   ├── checksum.py        Internet checksum and pseudo-header checksum
│   ├── ipv4.py            parse_ipv4, build_ipv4
│   ├── icmp.py            parse_icmp, make_echo_reply
│   ├── udp.py             parse_udp, build_udp
│   ├── tcp.py             parse_tcp, build_tcp
│   └── connection.py      TCP state machine for one connection
├── dissector.py           step 1
├── responder.py           step 2
├── udp_echo.py            step 3
├── tcp_server.py          step 4
├── tests/                 unit tests
├── docs/                  screenshots
└── setup.sh               creates tun0
```

## Testing

The tests check the checksum against the RFC 1071 example, parsers against known packets, build-and-parse round trips, the UDP zero-checksum rule, the pseudo header, the TCP state machine (including sequence number wraparound), and the servers' behavior on bad input: corrupted packets, other hosts, other ports and garbage. UDP and TCP known-answer bytes were generated with Scapy.

The server logic is plain functions that take bytes and return bytes, so it is tested without a TUN device. The live checks are `ping`, `nc` and `tcpdump`, shown above.

## What I learned

- A header's length is not fixed. I saw an IGMP packet with `ihl: 24`, so the parsers read the length from the packet instead of assuming 20 bytes.
- `ping` showed 100% loss until my code built the reply itself and recomputed the checksums.
- My first `build_udp` was copied from the IPv4 code and crashed. A UDP header is only four fields, and its checksum also covers the IP addresses through the pseudo header.
- An indentation mistake in my state machine made two test files fail to import, so only 42 of the 65 tests ran. The test output pointed me to it.
- `tcpdump` is a good independent check: what it showed matched what my programs logged.
