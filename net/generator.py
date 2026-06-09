from scapy.all import *
from scapy.layers.inet import *
from config.config import Config
from log.log import LoggerConfig
import time
import threading

class Generator:
    def __init__(self, net):
        # net.start()
    
        self.h1 = net.get('h1')
        self.h2 = net.get('h2')
        self.h3 = net.get('h3')
        self.h4 = net.get('h4')
        self.h5 = net.get('h5')
        self.h6 = net.get('h6')
        self.h7 = net.get('h7')
        self.h8 = net.get('h8')
        self.h9 = net.get('h9')

        self.users = [self.h2, self.h3, self.h4, self.h6, self.h7, self.h8]
        self.attackers = [self.h1, self.h9]
        self.victim = [self.h5]
        # self.victim[0].cmd('python3 -m http.server 80 &')
        self.victim[0].cmd('python3 ./net/handleTCP.py &')
        # 操作系统层面会对Normal TCP进行回应：RST,ACK包
        self.victim[0].cmd('iptables -A OUTPUT -p tcp --tcp-flags RST,ACK RST,ACK -j DROP')
        # 操作系统层面会对ACK flood进行回应：RST包
        self.victim[0].cmd('iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP')

        self.config = Config()

        self.lock = threading.Lock()
        self.logger = LoggerConfig.get_logger(__name__)

    def normal(self):
        duration = self.config.get_setting('duration')
        rate = self.config.get_setting('rate')
        min_size = self.config.get_setting('min_size')
        max_size = self.config.get_setting('max_size')
        dst_ip = self.victim[0].IP()

        # 存储所有用户线程
        user_threads = []

        # 为每个用户创建并启动线程
        for src in self.users:
            iface = str(src) + '-eth0'
            print("begin normal")
            cmd = (
                f"python3 ./net/normal.py udp {dst_ip} 54 {duration} {rate} {min_size} {max_size} {iface} & "
                f"python3 ./net/normal.py tcp {dst_ip} 80 {duration} {rate} {min_size} {max_size} {iface} & "
                "wait"  # 等待用户内部的两个脚本完成
            )
            # 创建线程，执行该用户的命令
            thread = threading.Thread(target=src.cmd, args=(cmd,))
            thread.start()
            user_threads.append(thread)

        # 等待所有用户线程完成
        for thread in user_threads:
            thread.join()

        # 所有用户均已完成，继续后续操作
        print("All users finished")

    def attack(self, level='light'):
        duration = self.config.get_setting('duration', level=level)
        min_size = self.config.get_setting('min_size', level=level)
        max_size = self.config.get_setting('max_size', level=level)
        rate = self.config.get_setting('rate', level=level)
        dst_ip = self.victim[0].IP()

        attacker_threads = []

        for attacker in self.attackers:
            if str(attacker) == 'h1':
                iface = 'h1-eth0'
            elif str(attacker) == 'h9':
                iface = 'h9-eth0'
            print("begin attack")
            cmd = (
                f"python3 ./net/ddos.py {dst_ip} 80 {duration} {rate} {min_size} {max_size} {iface}& "
                "wait"  # 等待所有后台进程完成
            )

            thread = threading.Thread(target=attacker.cmd, args=(cmd,))
            thread.start()
            attacker_threads.append(thread)
        
        # print(time.time(), " attack !!")

        # 等待所有用户线程完成
        for thread in attacker_threads:
            thread.join()

        # 所有用户均已完成，继续后续操作
        print("All attacker finished")
