import threading

from config.config import Config
from log.log import LoggerConfig

VICTIM_RESPONSE_SCRIPT = 'python3 ./net/handleTCP.py &'
DROP_TCP_RST_ACK_RULE = 'iptables -A OUTPUT -p tcp --tcp-flags RST,ACK RST,ACK -j DROP'
DROP_TCP_RST_RULE = 'iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP'


class Generator:
    def __init__(self, net):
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
        self._prepare_victim()

        self.config = Config()
        self.lock = threading.Lock()
        self.logger = LoggerConfig.get_logger(__name__)

    def _prepare_victim(self):
        victim_host = self.victim[0]
        victim_host.cmd(VICTIM_RESPONSE_SCRIPT)
        victim_host.cmd(DROP_TCP_RST_ACK_RULE)
        victim_host.cmd(DROP_TCP_RST_RULE)

    def _run_hosts_in_parallel(self, hosts, command_builder, start_message, finish_message):
        host_threads = []
        for host in hosts:
            print(start_message)
            command = command_builder(host)
            thread = threading.Thread(target=host.cmd, args=(command,))
            thread.start()
            host_threads.append(thread)

        for thread in host_threads:
            thread.join()

        print(finish_message)

    def normal(self):
        duration = self.config.get_setting('duration')
        rate = self.config.get_setting('rate')
        min_size = self.config.get_setting('min_size')
        max_size = self.config.get_setting('max_size')
        dst_ip = self.victim[0].IP()

        def build_command(src):
            iface = f"{src}-eth0"
            return (
                f"python3 ./net/normal.py udp {dst_ip} 54 {duration} {rate} {min_size} {max_size} {iface} & "
                f"python3 ./net/normal.py tcp {dst_ip} 80 {duration} {rate} {min_size} {max_size} {iface} & "
                "wait"
            )

        self._run_hosts_in_parallel(self.users, build_command, "begin normal", "All users finished")

    def attack(self, level='light'):
        duration = self.config.get_setting('duration', level=level)
        min_size = self.config.get_setting('min_size', level=level)
        max_size = self.config.get_setting('max_size', level=level)
        rate = self.config.get_setting('rate', level=level)
        dst_ip = self.victim[0].IP()

        def build_command(attacker):
            iface = f"{attacker}-eth0"
            return f"python3 ./net/ddos.py {dst_ip} 80 {duration} {rate} {min_size} {max_size} {iface}& wait"

        self._run_hosts_in_parallel(
            self.attackers,
            build_command,
            "begin attack",
            "All attacker finished",
        )
