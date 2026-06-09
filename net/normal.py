# # net/normal.py
# #!/usr/bin/env python3
# import sys
# import os
# import time
# import random
# from scapy.all import *
# from scapy.layers.inet import *

# def generate_udp_flow():
#     # 参数解析
#     type = sys.argv[1]
#     dst_ip = sys.argv[2]          # 目标IP
#     dst_port = int(sys.argv[3])   # 目标端口
#     duration = float(sys.argv[4]) # 持续时间(秒)
#     rate = float(sys.argv[5])     # 发包速率(packets/s)
#     min_size = int(sys.argv[6])   # 最小包大小(bytes)
#     max_size = int(sys.argv[7])   # 最大包大小(bytes)
#     iface = sys.argv[8]

#     total_packets = int(duration * rate)

#     print(f"{type} Starting flow to {dst_ip}:{dst_port} for {duration}s, rate {rate}pps")

#     try:
#         for count in range(total_packets):
#             # 动态生成随机包大小
#             pkt_size = random.randint(min_size, max_size)
#             payload_size = pkt_size - (40 if type == "tcp" else 28)
            
#             prefix = f"Normal{type}Traffic".encode()
#             # 生成随机负载（包含随机数据+时间戳）
#             random_payload = os.urandom(max(0, payload_size - len(prefix)))
#             payload = prefix + random_payload  # 将前缀添加到payload前面

#             ttl = random.randint(30, 128)
#             src_port = random.randint(1024, 49151)
#             dst_port = random.randint(1024, 49151)
#             dst_mac = "00:00:00:00:00:05"

#             if type == "tcp":
#                 pkt = Ether(dst=dst_mac)/IP(dst=dst_ip, ttl=ttl)/TCP(sport=src_port, dport=dst_port)/Raw(load=payload)
#             elif type == "udp":
#                 pkt = Ether(dst=dst_mac)/IP(dst=dst_ip, ttl=ttl)/UDP(sport=src_port, dport=dst_port)/Raw(load=payload)
            
#             # 发送数据包
#             sendpfast(pkt, pps=rate, iface=iface, file_cache=True)
            

#     except Exception as e:
#         print(e)

# if __name__ == "__main__":
#     if len(sys.argv) != 9:
#         sys.exit(1)
#     generate_udp_flow()

# #!/usr/bin/env python3
# import sys
# import os
# import time
# import random
# import math
# from threading import Lock
# from scapy.all import *
# from scapy.layers.inet import *

# BATCH_SIZE = 100

# class RateLimiter:
#     def __init__(self, rate):
#         self.tokens = 0
#         self.rate = rate
#         self.capacity = max(rate * 2, 1)
#         self.last_time = time.time()
#         self.lock = Lock()

#     def acquire(self, tokens=1):
#         with self.lock:
#             now = time.time()
#             delta = now - self.last_time
#             self.tokens = min(self.capacity, self.tokens + delta * self.rate)
#             if self.tokens >= tokens:
#                 self.tokens -= tokens
#                 self.last_time = now
#                 return True
#             return False

# def generate_flow():
#     protocol = sys.argv[1].lower()
#     dst_ip = sys.argv[2]
#     dst_port = int(sys.argv[3])
#     duration = float(sys.argv[4])
#     rate = float(sys.argv[5])
#     min_size = int(sys.argv[6])
#     max_size = int(sys.argv[7])
#     iface = sys.argv[8]

#     total_packets = int(duration * rate)
#     avg_size = (min_size + max_size) // 2
#     limiter = RateLimiter(rate)
#     batch = []
#     start_time = time.time()
#     last_batch_time = start_time

#     print(f"Sending {protocol.upper()} at {rate}pps ({calculate_mbps(rate, avg_size, protocol):.2f} Mbps)")

#     try:
#         for _ in range(total_packets):
#             # 包生成逻辑（同前）
#             # 动态生成随机包大小
#             pkt_size = random.randint(min_size, max_size)
#             payload_size = pkt_size - (40 if protocol == "tcp" else 28)
            
#             prefix = f"Normal{protocol}Traffic".encode()
#             # 生成随机负载（包含随机数据+时间戳）
#             random_payload = os.urandom(max(0, payload_size - len(prefix)))
#             payload = prefix + random_payload  # 将前缀添加到payload前面

#             ttl = random.randint(30, 128)
#             src_port = random.randint(1024, 49151)
#             dst_port = random.randint(1024, 49151)
#             dst_mac = "00:00:00:00:00:05"

#             if protocol == "tcp":
#                 pkt = Ether(dst=dst_mac)/IP(dst=dst_ip, ttl=ttl)/TCP(sport=src_port, dport=dst_port)/Raw(load=payload)
#             elif protocol == "udp":
#                 pkt = Ether(dst=dst_mac)/IP(dst=dst_ip, ttl=ttl)/UDP(sport=src_port, dport=dst_port)/Raw(load=payload)
            
#             batch.append(pkt)

#             # 批量发送逻辑
#             if len(batch) >= BATCH_SIZE:
#                 # 控制批次间隔
#                 current_time = time.time()
#                 expected_interval = BATCH_SIZE / rate
#                 actual_interval = current_time - last_batch_time
#                 if actual_interval < expected_interval:
#                     time.sleep(expected_interval - actual_interval)
                
#                 # 令牌桶控制
#                 if limiter.acquire(len(batch)):
#                     sendpfast(
#                         batch,
#                         iface=iface,
#                         pps=rate
#                     )
#                     last_batch_time = time.time()
#                     batch = []
            
#             # 微调控制
#             elapsed = time.time() - start_time
#             expected = elapsed * rate
#             if (_ + 1) > expected * 1.05:  # 允许5%误差
#                 time.sleep(0.0001)

#         # 发送剩余包
#         if batch:
#             sendpfast(batch, iface=iface)

#     except Exception as e:
#         print(f"Error: {str(e)}")

# def calculate_mbps(pps, avg_size, protocol):
#     bits_per_packet = (14 + 20 + (20 if protocol == "tcp" else 8) + avg_size) * 8
#     return (pps * bits_per_packet) / 1e6 * 1.1  # 10% overhead

# if __name__ == "__main__":
#     generate_flow()


#!/usr/bin/env python3
import sys
import os
import time
import random
from scapy.all import *
from scapy.layers.inet import *

BATCH_SIZE = 100

def generate_batch(protocol, dst_ip, min_size, max_size, dst_mac, batch_size):
    batch = []
    for _ in range(batch_size):
        # 随机确定包大小
        pkt_size = random.randint(min_size, max_size)
        header_size = 40 if protocol == "tcp" else 28
        payload_size = max(0, pkt_size - header_size)
        prefix = f"Normal{protocol.capitalize()}Traffic".encode()
        random_payload = os.urandom(max(0, payload_size - len(prefix)))
        payload = prefix + random_payload

        ttl = random.randint(30, 128)
        src_port = random.randint(1024, 49151)
        # 这里随机选择目标端口，你也可以固定使用传入的 dst_port
        rand_dst_port = random.randint(1024, 49151)

        if protocol == "tcp":
            pkt = Ether(dst=dst_mac) / IP(dst=dst_ip, ttl=ttl) / TCP(sport=src_port, dport=rand_dst_port) / Raw(load=payload)
        elif protocol == "udp":
            pkt = Ether(dst=dst_mac) / IP(dst=dst_ip, ttl=ttl) / UDP(sport=src_port, dport=rand_dst_port) / Raw(load=payload)
        else:
            sys.exit("Unsupported protocol")
        batch.append(pkt)
    return batch

def generate_flow():
    protocol = sys.argv[1].lower()
    dst_ip   = sys.argv[2]
    dst_port = int(sys.argv[3])    # 此参数暂未使用，可根据需要修改包构造逻辑
    duration = float(sys.argv[4])
    rate     = float(sys.argv[5])
    min_size = int(sys.argv[6])
    max_size = int(sys.argv[7])
    iface    = sys.argv[8]

    total_packets = int(duration * rate)
    dst_mac = "00:00:00:00:00:05"

    print(f"Sending {protocol.upper()} traffic at {rate} pps, total {total_packets} packets")
    batch_interval = BATCH_SIZE / rate  # 每批数据包应占用的时间

    sent_packets = 0
    start_time = time.time()
    
    while sent_packets < total_packets:
        remaining = total_packets - sent_packets
        current_batch_size = BATCH_SIZE if remaining >= BATCH_SIZE else remaining

        # 生成当前批次的数据包
        batch = generate_batch(protocol, dst_ip, min_size, max_size, dst_mac, current_batch_size)
        
        # 发送当前批次数据包，sendpfast 内部按照 pps 发送
        sendpfast(batch, iface=iface, pps=rate)
        sent_packets += current_batch_size

        # 保持整体发送速率
        elapsed = time.time() - start_time
        expected_elapsed = sent_packets / rate
        if expected_elapsed > elapsed:
            time.sleep(expected_elapsed - elapsed)

if __name__ == "__main__":
    if len(sys.argv) != 9:
        sys.exit("Usage: {} protocol dst_ip dst_port duration rate min_size max_size iface".format(sys.argv[0]))
    generate_flow()

