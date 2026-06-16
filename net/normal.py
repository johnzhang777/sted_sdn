#!/usr/bin/env python3
import os
import random
import sys
import time

from scapy.all import *
from scapy.layers.inet import *

BATCH_SIZE = 100
DST_MAC = "00:00:00:00:00:05"
HEADER_SIZES = {
    "tcp": 40,
    "udp": 28,
}


def generate_batch(protocol, dst_ip, min_size, max_size, dst_mac, batch_size):
    batch = []
    for _ in range(batch_size):
        pkt_size = random.randint(min_size, max_size)
        header_size = HEADER_SIZES[protocol]
        payload_size = max(0, pkt_size - header_size)
        prefix = f"Normal{protocol.capitalize()}Traffic".encode()
        random_payload = os.urandom(max(0, payload_size - len(prefix)))
        payload = prefix + random_payload

        ttl = random.randint(30, 128)
        src_port = random.randint(1024, 49151)
        rand_dst_port = random.randint(1024, 49151)

        if protocol == "tcp":
            packet = Ether(dst=dst_mac) / IP(dst=dst_ip, ttl=ttl) / TCP(
                sport=src_port,
                dport=rand_dst_port,
            ) / Raw(load=payload)
        elif protocol == "udp":
            packet = Ether(dst=dst_mac) / IP(dst=dst_ip, ttl=ttl) / UDP(
                sport=src_port,
                dport=rand_dst_port,
            ) / Raw(load=payload)
        else:
            sys.exit("Unsupported protocol")

        batch.append(packet)
    return batch


def generate_flow():
    protocol = sys.argv[1].lower()
    dst_ip = sys.argv[2]
    dst_port = int(sys.argv[3])
    duration = float(sys.argv[4])
    rate = float(sys.argv[5])
    min_size = int(sys.argv[6])
    max_size = int(sys.argv[7])
    iface = sys.argv[8]

    total_packets = int(duration * rate)

    print(f"Sending {protocol.upper()} traffic at {rate} pps, total {total_packets} packets")
    batch_interval = BATCH_SIZE / rate
    sent_packets = 0
    start_time = time.time()

    while sent_packets < total_packets:
        remaining = total_packets - sent_packets
        current_batch_size = BATCH_SIZE if remaining >= BATCH_SIZE else remaining
        batch = generate_batch(protocol, dst_ip, min_size, max_size, DST_MAC, current_batch_size)
        sendpfast(batch, iface=iface, pps=rate)
        sent_packets += current_batch_size

        elapsed = time.time() - start_time
        expected_elapsed = sent_packets / rate
        if expected_elapsed > elapsed:
            time.sleep(expected_elapsed - elapsed)


if __name__ == "__main__":
    if len(sys.argv) != 9:
        sys.exit("Usage: {} protocol dst_ip dst_port duration rate min_size max_size iface".format(sys.argv[0]))
    generate_flow()
