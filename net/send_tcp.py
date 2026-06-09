# net/send_tcp.py
#!/usr/bin/env python3
import sys
import os
import time
import random
from scapy.all import *
from scapy.layers.inet import *

def generate_tcp_flow():
    # 参数解析
    dst_ip = sys.argv[1]          # 目标IP
    dst_port = int(sys.argv[2])   # 目标端口
    duration = float(sys.argv[3]) # 持续时间(秒)
    rate = float(sys.argv[4])     # 发包速率(packets/s)
    min_size = int(sys.argv[5])   # 最小包大小(bytes)
    max_size = int(sys.argv[6])   # 最大包大小(bytes)

    total_packets = int(duration * rate)
    interval = 1.0 / rate

    print(f"[TCP] Starting flow to {dst_ip}:{dst_port} for {duration}s, rate {rate}pps")

    try:
        start_time = time.time()
        for count in range(total_packets):
            # 动态生成随机包大小
            pkt_size = random.randint(min_size, max_size)
            payload_size = pkt_size - 40  # 减去IP+TCP头部基础长度
            
            # 生成随机负载（包含随机数据+时间戳）
            prefix = "NormalTCPTraffic".encode()  # 将字符串编码为字节
            random_payload = os.urandom(max(0, payload_size - len(prefix)))
            payload = prefix + random_payload  # 将前缀添加到payload前面

            ttl = random.randint(30, 128)
            src_port = random.randint(1024, 49151)
            dst_port = random.randint(1024, 49151)

            # 构造TCP数据包
            pkt = IP(dst=dst_ip, ttl=ttl)/TCP(sport=src_port, dport=dst_port)/Raw(load=payload)
            # 发送数据包
            send(pkt, verbose=False)
            
            # 精确速率控制
            elapsed = time.time() - start_time
            expected_time = (count + 1) * interval
            sleep_time = max(0, expected_time - elapsed)
            time.sleep(sleep_time)

    except KeyboardInterrupt:
        print("\n[TCP] Flow generation interrupted")
    finally:
        print(f"[TCP] Sent {count+1}/{total_packets} packets")

if __name__ == "__main__":
    if len(sys.argv) != 7:
        print("Usage: send_tcp.py <dst_ip> <dst_port> <duration> <rate> <min_size> <max_size>")
        sys.exit(1)
    generate_tcp_flow()
