# Copyright (C) 2011 Nippon Telegraph and Telephone Corporation.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
# implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types
from ryu.lib.packet import in_proto, ipv4, icmp, tcp, udp
from config.config import Config
from log.log import LoggerConfig
from detect.detect import Detector
from ryu.lib import hub

import socket
import threading
import json
from datetime import datetime
import os
import time

global FLOW_SERIAL_NO
FLOW_SERIAL_NO = 0


def get_flow_number():
    global FLOW_SERIAL_NO
    FLOW_SERIAL_NO = FLOW_SERIAL_NO + 1
    return FLOW_SERIAL_NO

class SimpleSwitch13(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SimpleSwitch13, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.config = Config()
        self.server_ip, self.server_port, self.period = self.config.get_server()  
        self.start_socket_server()
        self.datapaths = {}
        self.detector = Detector()
        self.logger = LoggerConfig.get_logger(__name__)
        self.monitor_thread = hub.spawn(self._monitor_send_datapath)
        self.prev_bytes = 0
        self.prev_pkts = 0
        self.whether_detect = False
        self.consecutive_low = 0  # 连续低流量计数器
        self.THRESHOLD_CONSECUTIVE = 3  # 需要连续触发的次数（按需修改）
        self.key_pair_threshold = self.config.get_threshold('key_pair_threshold') # 触发检测的流量阈值（按需修改）
        self.pkts_per_sec = 0

    def start_socket_server(self):
        """启动 Socket 服务器线程"""
        server_thread = threading.Thread(target=self.socket_server)
        server_thread.daemon = True  # 后台运行
        server_thread.start()
        self.logger.info("Socket server started on port %d", self.server_port)

    def socket_server(self):
        """Socket 服务器，支持多客户端连接和大数据接收"""
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.bind((self.server_ip, self.server_port))
        server_socket.listen(5)
        self.logger.info("Socket server listening at %s:%d", self.server_ip, self.server_port)

        while True:
            conn, addr = server_socket.accept()
            self.logger.info("Connection established with %s", addr)

            # 为每个客户端启动一个独立的线程处理
            client_thread = threading.Thread(target=self.handle_client, args=(conn, addr))
            client_thread.daemon = True
            client_thread.start()

    def handle_client(self, conn: socket.socket, addr):
        """处理客户端连接，支持持续数据接收"""
        try:
            while True:
                # 读取 4 字节的头部，获取数据长度
                data_length_bytes = self.recv_all(conn, 4)
                if not data_length_bytes:
                    break  # 客户端断开

                data_length = int.from_bytes(data_length_bytes, byteorder='big')

                # 根据数据长度接收完整数据
                received_data = self.recv_all(conn, data_length)
                if not received_data:
                    break  # 客户端断开

                # time1 = time.time()
                data_str = received_data.decode()
                data_dict = json.loads(data_str)

                # 保存detect方法的参数
                detect_params = {
                    "timestamp": datetime.now().isoformat(),
                    "thread_id": threading.current_thread().ident,
                    "data_dict": data_dict,
                    "whether_detect": self.whether_detect,
                    "pkts_per_sec": self.pkts_per_sec,
                }
                # print(f"处理时间 {time.time()-time1}")

                # 线程安全地保存参数到文件
                self.save_detect_params(detect_params)
                
                self.detector.detect(data_dict, self.whether_detect, self.pkts_per_sec)
                # self.logger.warning("Received data from %s: %s", addr, data_str)

                # 发送回复
                response = f"Data received from {data_dict['switch']} successfully."
                conn.sendall(response.encode())

        except Exception as e:
            self.logger.error("Error with client %s: %s", addr, e)
        finally:
            conn.close()
            self.logger.info("Connection closed with %s", addr)
    
    def save_detect_params(self, params):
        """线程安全地保存detect参数到文件"""
        # 使用线程锁确保文件写入的原子性
        if not hasattr(self, '_detect_params_lock'):
            self._detect_params_lock = threading.Lock()
        
        with self._detect_params_lock:
            # 从环境变量获取JSON文件路径，如果不存在则使用默认路径
            json_file_path = os.environ.get('DETECT_PARAMS_FILE')
            
            # 将参数保存到JSON文件
            with open(json_file_path, "a", encoding='utf-8') as f:
                # 每个参数记录为一行JSON，方便后续读取
                json.dump(params, f, ensure_ascii=False)
                f.write('\n')  # 换行分隔每条记录
                f.flush()  # 确保数据立即写入磁盘

    def recv_all(self, conn:socket.socket, length):
        """确保接收指定长度的数据"""
        data = b""
        while len(data) < length:
            chunk = conn.recv(min(1024, length - len(data)))  # 按 1024 字节接收
            if not chunk:
                return None  # 客户端断开
            data += chunk
        return data

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        flow_serial_no = get_flow_number()
        self.add_flow(datapath, 0, match, actions, flow_serial_no)
        self.datapaths[datapath.id] = datapath


    def add_flow(self, datapath, priority, match, actions, serial_no, buffer_id=None, idletime=0, hardtime=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                             actions)]
        if buffer_id:
            mod = parser.OFPFlowMod(datapath=datapath, cookie=serial_no, buffer_id=buffer_id,
                                    idle_timeout=idletime, hard_timeout=hardtime,
                                    priority=priority, match=match,
                                    instructions=inst)
        else:
            mod = parser.OFPFlowMod(datapath=datapath, cookie=serial_no, priority=priority,
                                    idle_timeout=idletime, hard_timeout=hardtime,
                                    match=match, instructions=inst)
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        global match
        if ev.msg.msg_len < ev.msg.total_len:
            self.logger.debug("packet truncated: only %s of %s bytes",
                              ev.msg.msg_len, ev.msg.total_len)
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']
        length = msg.total_len

        pkt = packet.Packet(msg.data)
        
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        mac_dst = eth.dst
        mac_src = eth.src

        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})

        # learn a mac address to avoid FLOOD next time.
        self.mac_to_port[dpid][mac_src] = in_port

        if mac_dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][mac_dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # install a flow to avoid packet_in next time
        if out_port != ofproto.OFPP_FLOOD:

            # check IP Protocol and create a match for IP
            if eth.ethertype == ether_types.ETH_TYPE_IP:
                ip = pkt.get_protocol(ipv4.ipv4)
                ip_src = ip.src
                ip_dst = ip.dst
                protocol = ip.proto

                # if ICMP Protocol
                if protocol == in_proto.IPPROTO_ICMP:
                    t = pkt.get_protocol(icmp.icmp)
                    match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                            eth_src=mac_src, eth_dst=mac_dst,
                                            ipv4_src=ip_src, ipv4_dst=ip_dst,
                                            ip_proto=protocol, icmpv4_code=t.code,
                                            icmpv4_type=t.type)

                #  if TCP Protocol
                elif protocol == in_proto.IPPROTO_TCP:
                    t = pkt.get_protocol(tcp.tcp)
                    match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                            eth_src=mac_src, eth_dst=mac_dst,
                                            ip_proto=protocol)

                #  If UDP Protocol
                elif protocol == in_proto.IPPROTO_UDP:
                    u = pkt.get_protocol(udp.udp)
                    match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                            eth_src=mac_src, eth_dst=mac_dst,
                                            ipv4_src=ip_src, ipv4_dst=ip_dst,
                                            ip_proto=protocol,
                                            udp_src=u.src_port, udp_dst=u.dst_port)

                # verify if we have a valid buffer_id, if yes avoid to send both
                # flow_mod & packet_out
                if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                    flow_serial_no = get_flow_number()
                    self.add_flow(datapath, 1, match, actions, flow_serial_no, msg.buffer_id, idletime=20, hardtime=100)
                    return
                else:
                    flow_serial_no = get_flow_number()

                    self.add_flow(datapath, 1, match, actions, flow_serial_no, idletime=20, hardtime=100)
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    
    @set_ev_cls(ofp_event.EventOFPStateChange,
                [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        """方法用于对交换机的状态进行监听，比如上线或者下线
        例如：
        ryu.controller.handler.HANDSHAKE_DISPATCHER     交换 HELLO 讯息
        ryu.controller.handler.CONFIG_DISPATCHER       接收SwitchFeatures讯息
        ryu.controller.handler.MAIN_DISPATCHER    一般状态
        ryu.controller.handler.DEAD_DISPATCHER    联机中断"""
        datapath = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            if datapath.id not in self.datapaths:
                self.datapaths[datapath.id] = datapath
        elif ev.state == DEAD_DISPATCHER:
            if datapath.id in self.datapaths:
                del self.datapaths[datapath.id]
 
    def _monitor_send_datapath(self):
        """周期性的换机发送请求数据
        通过调用_request_status方法"""
        while True:
            for dp in self.datapaths.values():
                self._request_status(dp)
            hub.sleep(self.period)
 
    def _request_status(self, datapath):
        """方法用于控制器向交换机发送状态请求信息，
        比如说端口状态信息请求、流表状态信息请求等
        datapath是传递的交换机参数，用于明确向哪一个交换机发送请求信息"""
 
        """对于方法的实现
        在ofproto_v1_3_parser中有例子进行解释
        Example::
        def send_port_stats_request(self, datapath):
            ofp = datapath.ofproto
            ofp_parser = datapath.ofproto_parser
            req = ofp_parser.OFPPortStatsRequest(datapath, 0, ofp.OFPP_ANY)
            datapath.send_msg(req)"""
 
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
 
        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)
 
        req = parser.OFPPortStatsRequest(datapath, 0, ofproto.OFPP_ANY)
        datapath.send_msg(req)
    
    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_status_reply_handler(self, ev):
        """方法用来解析交换机返回的流表的数据，并将其在终端中打印出来"""
        body = ev.msg.body

        for stat in body:
            self.logger.info('%08x %-8x %-8d %-8d %-8d %-8d',
                            ev.msg.datapath.id, stat.port_no,
                            stat.rx_packets, stat.tx_packets,
                            stat.rx_bytes, stat.tx_bytes)
            if "%08x" % ev.msg.datapath.id == "00000002" and stat.port_no == 2:
                now_bytes = stat.rx_bytes+stat.tx_bytes
                now_pkts = stat.rx_packets+stat.tx_packets
                self.pkts_per_sec = int((now_pkts-self.prev_pkts)/self.period)
                bytes_per_sec = (now_bytes-self.prev_bytes)/self.period
                if self.pkts_per_sec < self.key_pair_threshold:
                    self.consecutive_low += 1
                    if self.consecutive_low >= self.THRESHOLD_CONSECUTIVE:
                        self.whether_detect = False
                        self.consecutive_low = 0  # 重置计数器避免重复触发
                else:
                    print("Detect!")
                    self.consecutive_low = 0  # 流量恢复时重置计数器
                    self.whether_detect = True  # 可选：恢复检测
                    
                print(self.pkts_per_sec, bytes_per_sec)
                self.prev_bytes = now_bytes
                self.prev_pkts = now_pkts