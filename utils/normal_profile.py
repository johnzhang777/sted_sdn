from collections import defaultdict

import numpy as np
import pyshark

from config.config import Config
from utils.clean import clean_pkt_info
from utils.entropy import calculate_entropies_for_all_pairs
from utils.parse import parse_packet

PROFILE_PCAP_PATH = './resources/2021-10-31-tcp.pcap'


class NormalProfile:
    def __init__(self):
        self.capture = pyshark.FileCapture(PROFILE_PCAP_PATH)
        self.config = Config()
        self.window_size = self.config.get_window_size()

    def group_values_by_key(self, dict_list):
        grouped = defaultdict(list)
        for item in dict_list:
            for key, value in item.items():
                grouped[key].append(value)

        return {key: round(np.mean(values), 4) for key, values in grouped.items()}

    def get_normal_proflie(self, a=0, b=10000):
        entropy = []
        packet_info = []
        total_count = 0
        window_count = 0

        for packet in self.capture:
            if total_count >= b:
                break
            if total_count < a:
                total_count += 1
                continue

            parsed_packet_info = parse_packet(packet)
            if parsed_packet_info is None:
                continue

            total_count += 1
            cleaned_packet = clean_pkt_info([parsed_packet_info])
            packet_info.append(cleaned_packet[0])
            window_count += 1
            if window_count >= self.window_size:
                window_count = 0
                entropy.append(calculate_entropies_for_all_pairs(packet_info))
                packet_info = []

        entropy = self.group_values_by_key(entropy)
        print(entropy)
        return entropy


if __name__ == '__main__':
    profile = NormalProfile()
    profile.get_normal_proflie(10000, 20000)
