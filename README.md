# TCP/IP stack in Python

<!-- TODO: one sentence in your own words: what is this project and why? -->

## Roadmap

| Step | What | Status |
|---|---|---|
| 1 | TUN device and packet dissector (IPv4, ICMP, UDP, TCP) | done |
| 2 | ICMP responder: `ping` is answered by this code | done |
| 3 | UDP echo server | planned |
| 4 | TCP handshake and teardown | planned |
| 5 | Reliable TCP data transfer (retransmission) | planned |
| 6 | Flow control and basic congestion control | planned |
| 7 | An application on top (chat) | planned |

## Requirements

Linux (developed on an Ubuntu VM), Python 3, `tcpdump` for verification.

## Setup and run

```bash
./setup.sh                  # creates tun0 (10.0.0.1/24), run after each reboot
python3 -m unittest -v      # run the tests

python3 dissector.py        # step 1: decode packets arriving on tun0
python3 responder.py        # step 2: answer ping (run only ONE program at a time)
ping 10.0.0.2
```

## Results

<!-- TODO: paste your real output here -->
<!-- Step 1: dissector output next to the matching tcpdump lines -->
<!-- Step 2: ping output (0% packet loss) and the tcpdump view of request and reply -->

## How it works

<!-- TODO: explain in your own words -->
<!-- - What a TUN device is, and the 10.0.0.1 / 10.0.0.2 setup -->
<!-- - How headers nest: IP header > ICMP/UDP/TCP header > data -->
<!-- - Why the IP header length is read from the packet instead of assuming 20 bytes -->
<!-- - How the Internet checksum works, and why TCP/UDP add a pseudo header -->
<!-- - How an echo reply is built from an echo request -->

## Limitations

- IPv4 only, no IP options when sending, no fragmentation
- Step 2 answers echo requests only
- Educational project, not meant for real use

## What I learned

<!-- TODO -->

## Notes

<!-- TODO: only write what is true, for example: -->
<!-- "I built this as a learning project, using Claude as a tutor and for initial code scaffolding. I ran, tested and reviewed it myself." -->
