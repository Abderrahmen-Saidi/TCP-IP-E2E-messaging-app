"""Send data to the TCP echo server, then do NOT read the echo for a while, like a slow client.

Without flow control the server pushes more than the client has room for. With it,
the data waits and is released as the client's window opens.

Usage: python3 slow_reader_check.py [bytes] [seconds to wait before reading]
       (default: 150000 bytes, 3 seconds)
"""
import os
import socket
import sys
import time


def main():
    size = int(sys.argv[1]) if len(sys.argv) > 1 else 150000
    wait = float(sys.argv[2]) if len(sys.argv) > 2 else 3.0
    data = os.urandom(size)
    start = time.monotonic()
    with socket.create_connection(("10.0.0.2", 7), timeout=120) as conn:
        conn.sendall(data)
        print(f"sent {size} bytes after {time.monotonic() - start:.2f}s, now not reading for {wait}s")
        time.sleep(wait)
        received = b""
        while len(received) < size:
            chunk = conn.recv(65536)
            if not chunk:
                break
            received += chunk
    seconds = time.monotonic() - start
    same = received == data
    print(f"read {len(received)} bytes back, identical: {same}, total {seconds:.1f}s")
    sys.exit(0 if same else 1)


if __name__ == "__main__":
    main()
