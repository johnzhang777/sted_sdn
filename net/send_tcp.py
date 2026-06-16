#!/usr/bin/env python3
import os
import random
import sys
import time

from scapy.all import *
from scapy.layers.inet import *

DEFAULT_PREFIX = "NormalTCPTraffic".encode()
TCP_HEADER_SIZE = 40


def generate_tcp_flow():
    dst_ip = sys.argv[1]
    dst_port = int(sys.argv[2])
    duration = float(sys.argv[3])
    rate = float(sys.argv[4])
    min_size = int(sys.argv[5])
    max_size = int(sys.argv[6])

    total_packets = int(duration * rate)
    interval = 1.0 / rate

    print(f"[TCP] Starting flow to {dst_ip}:{dst_port} for {duration}s, rate {rate}pps")

    try:
        start_time = time.time()
        for count in range(total_packets):
            pkt_size = random.randint(min_size, max_size)
            payload_size = pkt_size - TCP_HEADER_SIZE
            random_payload = os.urandom(max(0, payload_size - len(DEFAULT_PREFIX)))
            payload = DEFAULT_PREFIX + random_payload

            ttl = random.randint(30, 128)
            src_port = random.randint(1024, 49151)
            dst_port = random.randint(1024, 49151)
            packet = IP(dst=dst_ip, ttl=ttl) / TCP(sport=src_port, dport=dst_port) / Raw(load=payload)
            send(packet, verbose=False)

            elapsed = time.time() - start_time
            expected_time = (count + 1) * interval
            sleep_time = max(0, expected_time - elapsed)
            time.sleep(sleep_time)

    except KeyboardInterrupt:
        print("\n[TCP] Flow generation interrupted")
    finally:
        print(f"[TCP] Sent {count + 1}/{total_packets} packets")


if __name__ == "__main__":
    if len(sys.argv) != 7:
        print("Usage: send_tcp.py <dst_ip> <dst_port> <duration> <rate> <min_size> <max_size>")
        sys.exit(1)
    generate_tcp_flow()
