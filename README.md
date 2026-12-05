# Userspace TCP/IP Stack in Python

A TCP/IP stack built from scratch in Python, running in user space on Linux, with an end-to-end encrypted messenger planned on top of it.

Instead of calling the operating system's `socket()` API, the program reads raw IP packets from a virtual network interface and implements the protocols itself: parsing headers, verifying checksums, and building its own replies. Right now the stack can decode IPv4, ICMP, UDP and TCP packets, and it answers `ping`.

> **Status:** Steps 1 and 2 are done. The rest is planned, see the roadmap.

![ping answered by this stack, confirmed with tcpdump](docs/icmp-ping.png)

## Why this project

Network engineering usually means configuring protocols: OSPF, IPsec, VLANs. I wanted to understand how the protocols work underneath, down to individual header bytes and checksums. Building the stack myself, and checking it against `tcpdump` and the real Linux network stack, is the most direct way I found to learn that.

## Roadmap

| Step | What | Status |
|---|---|---|
| 1 | TUN device and packet dissector (IPv4, ICMP, UDP, TCP) | Done |
| 2 | ICMP responder: `ping` is answered by this code | Done |
| 3 | UDP echo server | Planned |
| 4 | TCP handshake and teardown (state machine) | Planned |
| 5 | Reliable TCP data transfer: sequence numbers, retransmission, out-of-order handling | Planned |
| 6 | Flow control and basic congestion control, with throughput graphs | Planned |
| 7 | Messaging application on top of the stack, with end-to-end encryption | Planned |

Each finished step is tagged in Git (`step-1`, `step-2`, ...).

## How it works

### The TUN device

A TUN device is a virtual network interface. Normally the kernel handles every packet. With TUN, the kernel sends packets for that interface to a file descriptor instead, and my program reads and writes them directly. Each read returns exactly one raw IP packet.

The setup (`setup.sh`) gives the kernel the address `10.0.0.1` on `tun0`. Nobody owns `10.0.0.2`, so anything sent to it arrives in my program, which acts as the host `10.0.0.2`.

TUN works at layer 3 and delivers IP packets. Its sibling, TAP, works at layer 2 and delivers Ethernet frames, which would also require implementing ARP. I chose TUN to keep the early steps focused on IP and above.

### Headers nest inside each other

```
+-----------+-----------------+----------------+
| IP header | ICMP/UDP/TCP    | payload        |
| (20+ B)   | header          |                |
+-----------+-----------------+----------------+
```

The IP header says how long it is and which protocol follows (1 = ICMP, 6 = TCP, 17 = UDP). Each parser decodes its own layer and hands the rest on.

### Variable header length

IPv4 headers are not always 20 bytes. The IHL field counts the header length in 4-byte units, so options make it larger. While testing I saw an IGMP packet with `ihl: 24`. A parser that assumed 20 bytes would start reading the payload 4 bytes too early. Both IPv4 and TCP work this way, so both parsers read the length from the packet.

### Byte order

Packet fields are big-endian ("network byte order"), while the CPU is little-endian. Every `struct` format in the code starts with `!` to read and write network byte order and to avoid alignment padding, so the format matches the packet layout exactly.

### The Internet checksum

IP, ICMP, UDP and TCP use the same checksum (RFC 1071):

1. Treat the data as 16-bit words and add them up, folding any carry back in.
2. Flip all bits. This is the checksum, which the sender puts in the packet.
3. The receiver sums the data **including the checksum field**. A correct packet adds up to all ones, and flipping that gives `0`.

So verification is just "does the recomputed checksum equal 0?". It detects accidental corruption only and offers no security.

### The pseudo header

UDP and TCP headers contain no IP addresses, and the IP header checksum covers only the IP header. To catch segments delivered to the wrong host, the sender includes the source IP, destination IP, protocol and length in the checksum calculation. These values are never sent. The receiver rebuilds them from the IP header it received. A unit test shows the effect: the same TCP segment verifies with the right addresses and fails with a different one.

### Answering a ping

For an ICMP echo request (type 8) addressed to `10.0.0.2`, `responder.py`:

1. verifies the IP and ICMP checksums and drops the packet if either is wrong
2. builds an echo reply (type 0) with the same id, sequence number and payload
3. recomputes the ICMP checksum, because changing the type changes it
4. wraps it in a new IPv4 header with source and destination swapped, and a fresh IP checksum
5. writes the packet back to `tun0`, where the kernel hands it to `ping`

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

### Step 2: ping answered by this code

`responder.py` running, `ping -c 3 10.0.0.2` in another terminal:

```
64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=8.79 ms
64 bytes from 10.0.0.2: icmp_seq=2 ttl=64 time=0.407 ms
64 bytes from 10.0.0.2: icmp_seq=3 ttl=64 time=0.156 ms

3 packets transmitted, 3 received, 0% packet loss
```

`tcpdump -i tun0 -n` running at the same time, as independent confirmation:

```
IP 10.0.0.1 > 10.0.0.2: ICMP echo request, id 14509, seq 1, length 64
IP 10.0.0.2 > 10.0.0.1: ICMP echo reply, id 14509, seq 1, length 64
IP 10.0.0.1 > 10.0.0.2: ICMP echo request, id 14509, seq 2, length 64
IP 10.0.0.2 > 10.0.0.1: ICMP echo reply, id 14509, seq 2, length 64
IP 10.0.0.1 > 10.0.0.2: ICMP echo request, id 14509, seq 3, length 64
IP 10.0.0.2 > 10.0.0.1: ICMP echo reply, id 14509, seq 3, length 64
```

### Step 1: packet dissector

<!-- TODO: run `python3 dissector.py` while generating traffic (ping, `nc -u`, `nc`) and paste your real output here, next to the matching tcpdump lines. -->

## Usage

Requirements: Linux with TUN support (developed on an Ubuntu VM), Python 3, and `tcpdump` for verification. No third-party Python packages are needed.

```bash
./setup.sh                   # create tun0 (10.0.0.1/24); re-run after every reboot
python3 -m unittest -v       # run the tests

# Step 1: decode packets arriving on tun0
python3 dissector.py         # hides multicast noise; use --all to show everything

# Step 2: answer ping
python3 responder.py
ping -c 3 10.0.0.2           # in another terminal
```

Only one program can hold `tun0` at a time. To watch traffic while the responder runs, use `sudo tcpdump -i tun0 -n`, not the dissector.

## Project structure

```
.
├── stack/                 the reusable library, grows with each step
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

The tests are known-answer tests for the checksum and the parsers, plus tests of the responder's decisions:

- the checksum matches the example in RFC 1071
- a published IPv4 header parses and verifies, and a corrupted one is detected
- a header with options is parsed using its IHL, not an assumed 20 bytes
- IP, ICMP, UDP and TCP packets survive a build-and-parse round trip
- a TCP segment fails verification when the pseudo-header IPs differ
- the responder answers valid pings, and ignores pings to other hosts, corrupted ICMP, other protocols and garbage

The responder's decision logic is a plain function (`handle`) that takes bytes and returns bytes, so it is testable without a TUN device. Beyond the unit tests, the live test is `ping` plus `tcpdump`, shown above.

## Design decisions

- **Python:** speed is irrelevant at this traffic volume, and `struct` makes every byte of a header visible. A later port to C is possible.
- **Validation before trust:** malformed or corrupted packets are dropped, never answered, and never crash the loop.
- **Small modules, one protocol each:** each later step adds files to `stack/` without rewriting earlier ones.

## Limitations

- IPv4 only; no IPv6
- No fragmentation, and no IP options when sending
- Echo requests are the only ICMP messages answered
- Single process and single-threaded; Linux only
- An educational project, not meant for production use

## Troubleshooting

| Problem | Fix |
|---|---|
| `ping` shows 100% loss | Make sure `responder.py` is running and `tun0` is up (`ip addr show tun0`) |
| `tun0` is missing after a reboot | Run `./setup.sh` again |
| `Device or resource busy` | Another program already holds `tun0`; stop it first |
| `Operation not permitted` | Run `./setup.sh` first, or run the script with `sudo` |

## What I learned

<!-- TODO: write this in your own words. Ideas from what you actually saw and did:
- the IGMP packet with ihl 24 and why the header length cannot be assumed
- the SYN that Linux keeps retrying with growing delays, which is TCP retransmission, coming in Step 5
- why a correct checksum sums to 0
- debugging with tcpdump as an independent reference -->

## References

- [RFC 791: Internet Protocol](https://www.rfc-editor.org/rfc/rfc791)
- [RFC 792: ICMP](https://www.rfc-editor.org/rfc/rfc792)
- [RFC 1071: Computing the Internet checksum](https://www.rfc-editor.org/rfc/rfc1071)
- [RFC 9293: TCP](https://www.rfc-editor.org/rfc/rfc9293)
- [Let's code a TCP/IP stack](https://saminiir.com/lets-code-tcp-ip-stack-1-ethernet-arp) by Sami Niiranen, a C implementation I used as a conceptual reference

## Notes

<!-- TODO: edit so it matches what is true for you. Suggested wording: -->
I built this as a learning project, using Claude (Anthropic) as a tutor and for initial code scaffolding. I ran it, tested it against `tcpdump` and real `ping`, and reviewed it myself.
