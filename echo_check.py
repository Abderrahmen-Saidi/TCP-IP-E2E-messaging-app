"""Send random data to the TCP echo server (10.0.0.2:7) and check that it comes back intact.

Usage: python3 echo_check.py [number of bytes]      (default 20000)
"""
import os
import socket
import sys
import time


def main():
    size = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    data = os.urandom(size)
    start = time.monotonic()
    with socket.create_connection(("10.0.0.2", 7), timeout=180) as conn:
        conn.sendall(data)
        received = b""
        while len(received) < size:
            chunk = conn.recv(65536)
            if not chunk:
                break
            received += chunk
    seconds = time.monotonic() - start
    same = received == data
    print(f"sent {size} bytes, got {len(received)} back, identical: {same}, took {seconds:.2f}s")
    sys.exit(0 if same else 1)


if __name__ == "__main__":
    main()
