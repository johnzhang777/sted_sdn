 # log_packet in collector.py
import threading
from pyshark import LiveCapture
from config.config import Config
from log.log import LoggerConfig
from utils.parse import parse_packet
import asyncio
import socket
import json
import re
import traceback

# global lock for thread-safe printing
output_lock = threading.Lock()

class PacketCollector:
    def __init__(self):
        self.live_captures = {}
        self.threads = []
        self.stop_event = threading.Event()
        self.count = 0
        self.config = Config()
        self.window_size = self.config.get_window_size()
        self.packet_window = []
        self.server_ip, self.server_port, self.period = self.config.get_server()  
        self.client_socket = None
        self.logger = LoggerConfig.get_logger(__name__)
        

    def start_capture(self, interfaces):
        self.connect_to_server()
        self.sniff_continuously(interfaces)

    def stop_capture(self):
        self.stop_event.set()
        self.logger.info(self.live_captures)
        for interface, capture in self.live_captures.items():
            asyncio.run(capture.close())
        self.live_captures.clear()
        self.disconnect_from_server()

    def connect_to_server(self):
        try:
            self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.client_socket.connect((self.server_ip, self.server_port))
        except Exception as e:
            self.logger.error(f"Failed to connect to server: {e}")

    def disconnect_from_server(self):
        if self.client_socket:
            self.client_socket.close()
            self.client_socket = None
            self.logger.info("Disconnected from server.")

    def sniff_continuously(self, interface):
        try:
            capture = LiveCapture(
                interface=interface,
                # use_ek=True,  # 提升性能
                custom_parameters=[
                    '-l',  # 立即刷新缓冲区
                    '-B 4096',  # 增大缓冲区
                    '-n'  # 禁用名称解析
                ]
            )

            if not isinstance(interface, list):
                interface = [interface]
            self.live_captures[interface[0]] = capture

            for packet in capture.sniff_continuously():
                try:
                    if self.stop_event.is_set():
                        break
                    packet_info = parse_packet(packet)
                    if packet_info is None:
                        continue
                    self.packet_window.append(packet_info)
                    if len(self.packet_window) == self.window_size:
                        self.send_data_to_server(self.packet_window, interface)
                        self.packet_window.clear()
                    self.count += 1
                except AttributeError as e:
                    self.logger.error(f"Error parsing packet: {e}")
        except KeyboardInterrupt:
            self.logger.error(f"Stopping capture on interface: {interface}")
            self.stop_capture()
        finally:
            self.stop_capture()

    def send_data_to_server(self, packet_window, interface):
        if not self.client_socket:
            self.logger.warning("Not connected to server.")
            return

        try:
            packet_window_json = json.dumps({
                "switch": interface[0][:2],
                "packets_info": packet_window
            })  # 将数据封装为 JSON 格式
            packet_bytes = packet_window_json.encode()  # 转换为字节流

            # 发送数据的长度（4字节头部表示数据长度）
            data_length = len(packet_bytes)
            self.client_socket.sendall(data_length.to_bytes(4, byteorder='big'))  

            # 分块发送大数据
            chunk_size = 1024
            for i in range(0, len(packet_bytes), chunk_size):
                self.client_socket.sendall(packet_bytes[i:i+chunk_size])

            # 接收服务器回复
            response = self.client_socket.recv(1024)
            # self.logger.info(f"Received from server: {response.decode()}")

        except Exception as e:
            self.logger.error(f"Error while sending data to the server: {e}")
            self.disconnect_from_server()
            self.connect_to_server()  # 尝试重新连接服务器

    def log_packet(self, packet_info, interface):
        with output_lock:
            self.logger.info(f"Packet captured on {interface}:")
            self.logger.info(packet_info)
            self.logger.info(self.count)
            self.logger.info('------------------')
