from mininet.link import TCLink
from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.topo import Topo

from config.config import Config
from net.switch import CustomSwitch

HOST_NAMES = [f'h{index}' for index in range(1, 10)]
SWITCH_NAMES = ['s1', 's2', 's3']
HOST_SWITCH_LINKS = [
    ('h1', 's1'),
    ('h2', 's1'),
    ('h3', 's1'),
    ('h4', 's2'),
    ('h5', 's2'),
    ('h6', 's2'),
    ('h7', 's3'),
    ('h8', 's3'),
    ('h9', 's3'),
]
SWITCH_LINKS = [('s1', 's2'), ('s2', 's3')]
CONTROLLER_NAME = 'c0'
CONTROLLER_IP = '127.0.0.1'
CONTROLLER_PORT = 6653


class MyTopo(Topo):
    def __init__(self, *args, **params):
        super().__init__(*args, **params)
        Topo.__init__(self)

    def build(self):
        config = Config()

        for host_name in HOST_NAMES:
            self.addHost(host_name, ip=config.get_ip(host_name), mac=config.get_mac(host_name))

        for switch_name in SWITCH_NAMES:
            self.addSwitch(switch_name, cls=CustomSwitch, protocols='OpenFlow13')

        for host_name, switch_name in HOST_SWITCH_LINKS:
            self.addLink(host_name, switch_name)

        for src_switch, dst_switch in SWITCH_LINKS:
            self.addLink(src_switch, dst_switch)

    def run(self):
        net = Mininet(
            topo=self,
            link=TCLink,
            controller=RemoteController(CONTROLLER_NAME, ip=CONTROLLER_IP, port=CONTROLLER_PORT),
        )
        net.start()
        return net
