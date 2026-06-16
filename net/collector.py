import asyncio
import json
import socket
import threading

from pyshark import LiveCapture

from config.config import Config
from log.log import LoggerConfig
from utils.parse import parse_packet

output_lock = threading.Lock()
SOCKET_HEADER_BYTES = 4
SOCKET_CHUNK_SIZE = 1024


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
        except Exception as error:
            self.logger.error(f"Failed to connect to server: {error}")

    def disconnect_from_server(self):
        if self.client_socket:
            self.client_socket.close()
            self.client_socket = None
            self.logger.info("Disconnected from server.")

    def _build_capture(self, interface):
        return LiveCapture(
            interface=interface,
            custom_parameters=[
                '-l',
                '-B 4096',
                '-n',
            ],
        )

    def sniff_continuously(self, interface):
        try:
            capture = self._build_capture(interface)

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
                except AttributeError as error:
                    self.logger.error(f"Error parsing packet: {error}")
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
            packet_window_json = json.dumps(
                {
                    "switch": interface[0][:2],
                    "packets_info": packet_window,
                }
            )
            packet_bytes = packet_window_json.encode()
            data_length = len(packet_bytes)
            self.client_socket.sendall(data_length.to_bytes(SOCKET_HEADER_BYTES, byteorder='big'))

            for index in range(0, len(packet_bytes), SOCKET_CHUNK_SIZE):
                self.client_socket.sendall(packet_bytes[index:index + SOCKET_CHUNK_SIZE])

            response = self.client_socket.recv(SOCKET_CHUNK_SIZE)
        except Exception as error:
            self.logger.error(f"Error while sending data to the server: {error}")
            self.disconnect_from_server()
            self.connect_to_server()

    def log_packet(self, packet_info, interface):
        with output_lock:
            self.logger.info(f"Packet captured on {interface}:")
            self.logger.info(packet_info)
            self.logger.info(self.count)
            self.logger.info('------------------')
