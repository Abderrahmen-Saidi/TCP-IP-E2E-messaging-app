#!/bin/bash
# Create the virtual interface tun0.
set -e
sudo ip tuntap add dev tun0 mode tun user "$USER" 2>/dev/null || true
sudo ip addr replace 10.0.0.1/24 dev tun0
sudo ip link set tun0 up

echo "tun0 ready: kernel is 10.0.0.1, stack is 10.0.0.2"
