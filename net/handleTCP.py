import os
import queue
import random
import time
from threading import Thread

from scapy.all import *
from scapy.layers.inet import *
from scapy.layers.l2 import Ether

send_queue = queue.Queue()
BATCH_SIZE = 10
IFACE = "h5-eth0"
NUM_WORKERS = 100
TCP_TRIGGER_FLAGS = {"S", "A"}
PAYLOAD_RESPONSES = {
    "SYNFloodAttack": "SYNAttackRes",
    "ACKFloodAttack": "ACKAttackRes",
    "Normal": "NormalRes",
}
PAYLOAD_REPLY_FLAGS = {
    "SYNFloodAttack": 'SA',
    "ACKFloodAttack": 'RA',
    "Normal": 'SA',
}


def worker():
    while True:
        packets = []
        start_time = time.time()

        while time.time() - start_time < 0.01 and len(packets) < BATCH_SIZE:
            try:
                packets.append(send_queue.get_nowait())
            except queue.Empty:
                break

        if packets:
            try:
                sendpfast(packets)
            except Exception as error:
                with open("./error_in_handle.txt", "a") as file:
                    file.write(str(error))
                    file.write("\n")


workers = []
for _ in range(NUM_WORKERS):
    thread = Thread(target=worker, daemon=True)
    thread.start()
    workers.append(thread)


def generate(src_ip, dst_ip, src_mac, dst_mac, sport, dport, flag, seq, reply, ttl):
    eth = Ether(src=src_mac, dst=dst_mac)
    ip = IP(src=src_ip, dst=dst_ip, ttl=ttl)
    tcp = TCP(
        sport=sport,
        dport=dport,
        flags=flag,
        seq=random.randint(1, 65535),
        ack=seq + 1,
    )
    modified_pkt = eth / ip / tcp / Raw(load=reply)
    send_queue.put(modified_pkt)


def _extract_payload(packet):
    if not packet.haslayer(Raw):
        return ""

    try:
        return packet[Raw].load.decode("utf-8", errors="ignore")
    except Exception:
        return ""


def handle(pkt):
    if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
        return

    eth = pkt[Ether]
    tcp_layer = pkt[TCP]
    ttl = pkt[IP].ttl + random.randint(-5, 5)

    if tcp_layer.flags not in TCP_TRIGGER_FLAGS:
        return

    payload = _extract_payload(pkt)
    for marker, reply in PAYLOAD_RESPONSES.items():
        if marker in payload:
            generate(
                pkt[IP].dst,
                pkt[IP].src,
                eth.dst,
                eth.src,
                tcp_layer.dport,
                tcp_layer.sport,
                PAYLOAD_REPLY_FLAGS[marker],
                tcp_layer.seq,
                reply,
                ttl,
            )
            break


if __name__ == "__main__":
    sniff(filter="tcp", prn=handle, store=0)
