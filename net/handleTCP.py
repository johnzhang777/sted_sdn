# from scapy.all import *
# from scapy.layers.inet import *
# import os, random, queue
# from threading import Thread

# # 定义全局队列，用于存放待发送的数据包
# send_queue = queue.Queue()

# def worker():
#     while True:
#         pkt = send_queue.get()
#         if pkt is None:
#             break
#         try:
#             send(pkt, verbose=0)
#             # with open("./pkt.txt", "a") as f:
#             #     f.write("success")
#             #     f.write("\n")
#             #     f.close()
#         except Exception as e:
#             with open("./pkt.txt", "a") as f:
#                 f.write(e)
#                 f.write("\n")
#                 f.close()
#         send_queue.task_done()

# # 启动固定数量的工作线程，比如20个
# num_workers = 500
# workers = []
# for _ in range(num_workers):
#     t = Thread(target=worker, daemon=True)
#     t.start()
#     workers.append(t)

# def generate(src, dst, sport, dport, flag, seq, reply, ttl):
#     ip_resp = IP(src=src, dst=dst, ttl=ttl)
#     tcp_resp = TCP(
#         sport=sport,
#         dport=dport,
#         flags=flag,
#         seq=random.randint(1, 65535),
#         ack= seq + 1
#     )
#     modifiled_pkt = ip_resp / tcp_resp / Raw(load=reply)
    
#     # 将构造好的数据包放入队列，由工作线程负责发送
#     send_queue.put(modifiled_pkt)

# def handle(pkt):
#     if pkt.haslayer(IP) and pkt.haslayer(TCP):
#         tcp_layer = pkt[TCP]
#         ttl = pkt[IP].ttl + random.randint(-5, 5)
#         if tcp_layer.flags == "S" or tcp_layer.flags == "A":
#             payload = ""
#             if pkt.haslayer(Raw):
#                 try:
#                     payload = pkt[Raw].load.decode("utf-8", errors="ignore")
#                 except Exception:
#                     payload = ""
#             if "SYNFloodAttack" in payload:
#                 reply = "SYNAttackRes"
#                 flag = 'SA'
#                 generate(pkt[IP].dst, pkt[IP].src, tcp_layer.dport, tcp_layer.sport, flag, tcp_layer.seq, reply, ttl)
#             elif "ACKFloodAttack" in payload:
#                 reply = "ACKAttackRes"
#                 flag = 'RA'
#                 generate(pkt[IP].dst, pkt[IP].src, tcp_layer.dport, tcp_layer.sport, flag, tcp_layer.seq, reply, ttl)
#             elif "Normal" in payload:
#                 reply = "NormalRes"
#                 flag1 = 'SA'
#                 flag2 = 'R'
#                 generate(pkt[IP].dst, pkt[IP].src, tcp_layer.dport, tcp_layer.sport, flag1, tcp_layer.seq, reply, ttl)
#                 # generate(pkt[IP].src, pkt[IP].dst, tcp_layer.sport, tcp_layer.dport, flag2, tcp_layer.seq, reply)
            
# if __name__ == "__main__":
#     sniff(filter="tcp", prn=handle, store=0)

# 该代码可能导致数量问题
# from scapy.all import *
# from scapy.layers.inet import *
# from scapy.layers.l2 import Ether
# import os, random, queue, time
# from threading import Thread

# # 定义全局队列，用于存放待发送的二级数据包
# send_queue = queue.Queue()
# BATCH_SIZE = 200  # 每积累1000个包后批量发送
# IFACE = "h5-eth0"     # 根据实际情况修改网卡名称

# def batch_sender():
#     while True:
#         packets = []
#         try:
#             # 尝试阻塞获取一个数据包，等待时间为0.1秒
#             pkt = send_queue.get()
#             packets.append(pkt)
#             send_queue.task_done()
#         except queue.Empty:
#             # 队列为空时直接跳过这次循环
#             continue
#         # 积累BATCH_SIZE个数据包或非空时发送
#         while not send_queue.empty() and len(packets) < BATCH_SIZE:
#             pkt = send_queue.get()
#             packets.append(pkt)
#             send_queue.task_done()
        
#         if packets:
#             try:
#                 # 使用sendpfast发送批量包
#                 sendpfast(packets, iface=IFACE, file_cache=True)
#             except Exception as e:
#                 with open("./pkt.txt", "a") as f:
#                     f.write(f"Send error: {str(e)}\n")


# # 启动发送线程
# sender_thread = Thread(target=batch_sender, daemon=True)
# sender_thread.start()

# def generate(src_ip, dst_ip, src_mac, dst_mac, sport, dport, flag, seq, reply, ttl):
#     # 构造二层数据包
#     eth = Ether(src=src_mac, dst=dst_mac)
#     ip = IP(src=src_ip, dst=dst_ip, ttl=ttl)
#     tcp = TCP(
#         sport=sport,
#         dport=dport,
#         flags=flag,
#         seq=random.randint(1, 65535),
#         ack=seq + 1
#     )
#     modified_pkt = eth / ip / tcp / Raw(load=reply)
#     send_queue.put(modified_pkt)

# def handle(pkt):
#     if pkt.haslayer(IP) and pkt.haslayer(TCP):
#         eth = pkt[Ether]
#         tcp_layer = pkt[TCP]
#         ttl = pkt[IP].ttl + random.randint(-5, 5)
#         if tcp_layer.flags == "S" or tcp_layer.flags == "A":
#             payload = ""
#             if pkt.haslayer(Raw):
#                 try:
#                     payload = pkt[Raw].load.decode("utf-8", errors="ignore")
#                 except Exception:
#                     payload = ""
#             if "SYNFloodAttack" in payload:
#                 reply = "SYNAttackRes"
#                 flag = 'SA'
#                 generate(pkt[IP].dst, pkt[IP].src, eth.dst, eth.src, tcp_layer.dport, tcp_layer.sport, flag, tcp_layer.seq, reply, ttl)
#             elif "ACKFloodAttack" in payload:
#                 reply = "ACKAttackRes"
#                 flag = 'RA'
#                 generate(pkt[IP].dst, pkt[IP].src, eth.dst, eth.src, tcp_layer.dport, tcp_layer.sport, flag, tcp_layer.seq, reply, ttl)
#             elif "Normal" in payload:
#                 reply = "NormalRes"
#                 flag1 = 'SA'
#                 flag2 = 'R'
#                 generate(pkt[IP].dst, pkt[IP].src, eth.dst, eth.src, tcp_layer.dport, tcp_layer.sport, flag1, tcp_layer.seq, reply, ttl)
#                 # generate(pkt[IP].src, pkt[IP].dst, tcp_layer.sport, tcp_layer.dport, flag2, tcp_layer.seq, reply)
# if __name__ == "__main__":
#     sniff(filter="tcp", prn=handle, store=0)

from scapy.all import *
from scapy.layers.inet import *
from scapy.layers.l2 import Ether
import os, random, queue, time
from threading import Thread

# 定义全局队列，用于存放待发送的二级数据包
send_queue = queue.Queue()
BATCH_SIZE = 10  # 每积累1000个包后批量发送
IFACE = "h5-eth0"     # 根据实际情况修改网卡名称

def worker():
    while True:
        pkts = []
        start_time = time.time()
        while time.time()-start_time < 0.01 and len(pkts) < BATCH_SIZE:
            try:
                pkt = send_queue.get_nowait()
                pkts.append(pkt)
            except queue.Empty:
                break

        if pkts:
            try:
                sendpfast(pkts)
            except Exception as e:
                with open("./error_in_handle.txt", "a") as f:
                    f.write(e)
                    f.write("\n")
                    f.close()
        # send_queue.task_done()

# 启动固定数量的工作线程，比如20个
num_workers = 100
workers = []
for _ in range(num_workers):
    t = Thread(target=worker, daemon=True)
    t.start()
    workers.append(t)

def generate(src_ip, dst_ip, src_mac, dst_mac, sport, dport, flag, seq, reply, ttl):
    # 构造二层数据包
    eth = Ether(src=src_mac, dst=dst_mac)
    ip = IP(src=src_ip, dst=dst_ip, ttl=ttl)
    tcp = TCP(
        sport=sport,
        dport=dport,
        flags=flag,
        seq=random.randint(1, 65535),
        ack=seq + 1
    )
    modified_pkt = eth / ip / tcp / Raw(load=reply)
    send_queue.put(modified_pkt)

def handle(pkt):
    if pkt.haslayer(IP) and pkt.haslayer(TCP):
        eth = pkt[Ether]
        tcp_layer = pkt[TCP]
        ttl = pkt[IP].ttl + random.randint(-5, 5)
        if tcp_layer.flags == "S" or tcp_layer.flags == "A":
            payload = ""
            if pkt.haslayer(Raw):
                try:
                    payload = pkt[Raw].load.decode("utf-8", errors="ignore")
                except Exception:
                    payload = ""
            if "SYNFloodAttack" in payload:
                reply = "SYNAttackRes"
                flag = 'SA'
                generate(pkt[IP].dst, pkt[IP].src, eth.dst, eth.src, tcp_layer.dport, tcp_layer.sport, flag, tcp_layer.seq, reply, ttl)
            elif "ACKFloodAttack" in payload:
                reply = "ACKAttackRes"
                flag = 'RA'
                generate(pkt[IP].dst, pkt[IP].src, eth.dst, eth.src, tcp_layer.dport, tcp_layer.sport, flag, tcp_layer.seq, reply, ttl)
            elif "Normal" in payload:
                reply = "NormalRes"
                flag1 = 'SA'
                generate(pkt[IP].dst, pkt[IP].src, eth.dst, eth.src, tcp_layer.dport, tcp_layer.sport, flag1, tcp_layer.seq, reply, ttl)

if __name__ == "__main__":
    sniff(filter="tcp", prn=handle, store=0)

# #!/usr/bin/env python3
# from scapy.all import *
# from scapy.layers.inet import *
# from scapy.layers.l2 import Ether
# import os, random, time
# from concurrent.futures import ThreadPoolExecutor

# # 固定线程池的大小
# MAX_THREADS = 50  
# IFACE = "h5-eth0"     # 根据实际情况修改网卡名称

# # 创建线程池
# executor = ThreadPoolExecutor(max_workers=MAX_THREADS)

# def send_packet(packet):
#     try:
#         # 这里用sendpfast发送单个包（也可传入列表：[packet]），文件缓存可提高发送效率
#         sendpfast(packet, iface=IFACE, file_cache=True)
#     except Exception as e:
#         with open("./pkt.txt", "a") as f:
#             f.write(f"Send error: {str(e)}\n")

# def generate(src_ip, dst_ip, src_mac, dst_mac, sport, dport, flag, seq, reply, ttl):
#     """
#     构造二层数据包，并通过线程池提交发送任务
#     """
#     eth = Ether(src=src_mac, dst=dst_mac)
#     ip = IP(src=src_ip, dst=dst_ip, ttl=ttl)
#     tcp = TCP(
#         sport=sport,
#         dport=dport,
#         flags=flag,
#         seq=random.randint(1, 65535),
#         ack=seq + 1
#     )
#     modified_pkt = eth / ip / tcp / Raw(load=reply)
#     # 提交发送任务，线程池控制总线程数不超过MAX_THREADS
#     executor.submit(send_packet, modified_pkt)

# def handle(pkt):
#     if pkt.haslayer(IP) and pkt.haslayer(TCP):
#         eth = pkt[Ether]
#         tcp_layer = pkt[TCP]
#         ttl = pkt[IP].ttl + random.randint(-5, 5)
#         if tcp_layer.flags == "S" or tcp_layer.flags == "A":
#             payload = ""
#             if pkt.haslayer(Raw):
#                 try:
#                     payload = pkt[Raw].load.decode("utf-8", errors="ignore")
#                 except Exception:
#                     payload = ""
#             if "SYNFloodAttack" in payload:
#                 reply = "SYNAttackRes"
#                 flag = 'SA'
#                 generate(pkt[IP].dst, pkt[IP].src, eth.dst, eth.src,
#                          tcp_layer.dport, tcp_layer.sport, flag, tcp_layer.seq, reply, ttl)
#             elif "ACKFloodAttack" in payload:
#                 reply = "ACKAttackRes"
#                 flag = 'RA'
#                 generate(pkt[IP].dst, pkt[IP].src, eth.dst, eth.src,
#                          tcp_layer.dport, tcp_layer.sport, flag, tcp_layer.seq, reply, ttl)
#             elif "Normal" in payload:
#                 reply = "NormalRes"
#                 flag1 = 'SA'
#                 generate(pkt[IP].dst, pkt[IP].src, eth.dst, eth.src,
#                          tcp_layer.dport, tcp_layer.sport, flag1, tcp_layer.seq, reply, ttl)
#                 # 如有需要，可以再开一个线程发送其它响应
#                 # flag2 = 'R'
#                 # generate(pkt[IP].src, pkt[IP].dst, eth.src, eth.dst,
#                 #         tcp_layer.sport, tcp_layer.dport, flag2, tcp_layer.seq, reply, ttl)

# if __name__ == "__main__":
#     sniff(filter="tcp", prn=handle, store=0)
