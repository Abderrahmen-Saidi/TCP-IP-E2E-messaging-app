# Userspace TCP/IP Stack in Python

I'm building a TCP/IP stack from scratch in Python, running in user space on Linux. The long-term goal is an end-to-end encrypted messenger running on top of it.

Instead of using the operating system's `socket()` API, my program reads raw IP packets from a virtual network interface and handles the protocols itself: parsing headers, checking checksums and building its own replies. So far it decodes IPv4, ICMP, UDP and TCP packets, and it answers `ping` (ICMP echo requests only).

![ping answered by my stack, confirmed with tcpdump](docs/icmp-ping.png)

## Why this project

My other projects configure and automate networks (OSPF, IPsec, VLANs). I wanted to understand how the protocols work underneath, down to the header bytes and checksums. Building them myself and comparing the result with `tcpdump` and the real Linux network stack is how I'm doing that.

## Roadmap

| Step | What | Status |
|---|---|---|
| 1 | TUN device and packet dissector (IPv4, ICMP, UDP, TCP) | Done |
| 2 | ICMP responder: `ping` is answered by my code | Done |
| 3 | UDP echo server | Planned |
| 4 | TCP handshake and teardown (state machine) | Planned |
| 5 | Reliable TCP data transfer: retransmission, out-of-order segments | Planned |
| 6 | Flow control and basic congestion control | Planned |
| 7 | Messaging app on top of the stack, with end-to-end encryption | Planned |

Each finished step is tagged in Git (`step-1`, `step-2`, ...).

## How it works

### The TUN device

A TUN device is a virtual network interface. Normally the kernel handles every packet. With TUN, the kernel gives the packets for that interface to my program instead, and each read returns one raw IP packet.

`setup.sh` gives the kernel the address `10.0.0.1` on `tun0`. Nobody owns `10.0.0.2`, so anything sent there arrives in my program, which acts as the host `10.0.0.2`.

TUN works at layer 3 (IP packets). TAP works at layer 2 (Ethernet frames) and would also need ARP. I chose TUN to start with IP and above.

### Headers nest inside each other

```
+-----------+-----------------+----------------+
| IP header | ICMP/UDP/TCP    | payload        |
| (20+ B)   | header          |                |
+-----------+-----------------+----------------+
```

The IP header says how long it is and which protocol comes next (1 = ICMP, 6 = TCP, 17 = UDP). Each parser decodes its own layer and passes the rest on.

### Variable header length

An IPv4 header is not always 20 bytes. The IHL field counts its length in 4-byte units, so IP options make it longer. In my capture I saw an IGMP packet with `ihl: 24`. If I had assumed 20 bytes, I would have started reading the payload 4 bytes too early. TCP headers work the same way, so both parsers read the length from the packet.

### Byte order

Packet fields are big-endian (network byte order), but my CPU is little-endian. Every `struct` format in the code starts with `!`, which reads and writes network byte order and adds no padding, so the format matches the packet exactly.

### The Internet checksum

IP, ICMP, UDP and TCP all use the same checksum (RFC 1071):

1. Add the data up as 16-bit words, folding any carry back in.
2. Flip all the bits. That is the checksum, and the sender puts it in the packet.
3. The receiver adds up the data including the checksum field. A correct packet sums to all ones, and flipping that gives `0`.

So checking a packet means checking that the result is 0. It catches accidental corruption only, not tampering.

### The pseudo header

UDP and TCP headers don't contain IP addresses, and the IP checksum only covers the IP header. To catch a segment that reached the wrong host, the sender also puts the source IP, destination IP, protocol and length into the checksum calculation. These values are not sent. The receiver rebuilds them from the IP header. One of my tests shows it: the same TCP segment passes with the right IPs and fails with different ones.

### Answering a ping

For an ICMP echo request (type 8) sent to `10.0.0.2`, `responder.py`:

1. checks the IP and ICMP checksums and drops the packet if either is wrong
2. builds an echo reply (type 0) with the same id, sequence number and payload
3. recomputes the ICMP checksum, because changing the type changes it
4. puts it in a new IPv4 header with source and destination swapped and a fresh IP checksum
5. writes it back to `tun0`, where the kernel hands it to `ping`

```mermaid
sequenceDiagram
    participant P as ping (kernel)
    participant T as tun0
    participant S as responder.py
    P->>T: ICMP echo request to 10.0.0.2
    T->>S: raw IP packet (os.read)
    S->>S: parse, verify checksums, build reply
    S->>T: raw IP packet (os.write)
    T->>P: ICMP echo reply
```

## Results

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

### Step 1: packet dissector

<!-- TODO: run `python3 dissector.py` while generating traffic (ping, `nc -u`, `nc`) and paste your real output here. -->

## Usage

Needs Linux with TUN support (I use an Ubuntu VM), Python 3 and `tcpdump`. No extra Python packages.

```bash
./setup.sh                   # create tun0 (10.0.0.1/24); run again after every reboot
python3 -m unittest -v       # run the tests

# Step 1: decode packets arriving on tun0
python3 dissector.py         # hides multicast noise; --all shows everything

# Step 2: answer ping
python3 responder.py
ping -c 3 10.0.0.2           # in another terminal
```

Only one program can use `tun0` at a time. To watch traffic while the responder runs, use `sudo tcpdump -i tun0 -n`.

## Project structure

```
.
├── stack/                 the library, grows with each step
│   ├── tun.py             opens the TUN device
│   ├── checksum.py        Internet checksum and pseudo-header checksum
│   ├── ipv4.py            parse_ipv4, build_ipv4
│   ├── icmp.py            parse_icmp, make_echo_reply
│   ├── udp.py             UDP parser
│   └── tcp.py             TCP parser
├── dissector.py           step 1: decode and print packets
├── responder.py           step 2: answer ping
├── tests/                 unit tests
├── docs/                  screenshots
└── setup.sh               creates tun0
```

## Testing

The unit tests cover:

- the checksum against the example in RFC 1071
- a published IPv4 header: parsed and verified, and detected when corrupted
- a header with options, parsed using its IHL instead of an assumed 20 bytes
- build-and-parse round trips for IP, ICMP, UDP and TCP
- a TCP segment failing verification when the pseudo-header IPs differ
- the responder answering valid pings and ignoring pings to other hosts, corrupted ICMP, other protocols and garbage

The responder's logic is a plain function (`handle`) that takes bytes and returns bytes, so it can be tested without a TUN device. The live test is `ping` plus `tcpdump`, shown above.

## What I learned

<!-- TODO: write this yourself, in your own words. Things you actually saw:
- the IGMP packet with ihl 24, and why the header length can't be assumed
- the SYN that Linux keeps retrying with growing delays (TCP retransmission, Step 5)
- why a correct checksum sums to 0
- using tcpdump as an independent check -->
