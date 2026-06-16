import os
import time
from typing import Dict

import numpy as np

from config.config import Config
from detect.chebyshev import ChebyshevDetector
from detect.cusum import CUSUMDetector
from detect.dynamicThreshold import DynamicThreshold
from detect.holtWinters import HoltWintersDetector
from utils.clean import clean_pkt_info
from utils.entropy import cal_time_entropy, calculate_entropies_for_all_pairs, calculate_entropy


class Detector:
    """Main online detector used by the controller pipeline.

    The algorithm follows four steps for every packet window:
    1. Convert parsed packet records into numeric features.
    2. Estimate the most informative feature pair when the controller marks the
       current traffic state as suspicious.
    3. Compute spatial entropy and temporal entropy, then fuse them using the
       paper's beta coefficient.
    4. Compare the fused entropy against the adaptive threshold to emit a label.

    The threshold path is intentionally preserved exactly so that existing
    experiment outputs remain unchanged.
    """

    DEFAULT_RESULT_PATH = [
        "./detect/detection_results.txt",
        "./detect/detection_time.txt",
        "./log/entropy_diff.txt",
    ]
    DEFAULT_KEY_PAIR = ('destination_ip', 'destination_port')

    def __init__(self, result_path=DEFAULT_RESULT_PATH):
        self.columns = [
            "source_ip",
            "destination_ip",
            "source_port",
            "destination_port",
            "protocol",
            "packet_length",
            "ttl",
            "tcp_flags",
        ]
        self.enouth = 0
        self.key_pair = None
        self.normal_profile = {
            ('packet_length', 'ttl'): 0.881,
            ('packet_length', 'source_ip'): 0.9463,
            ('packet_length', 'destination_ip'): 0.9693,
            ('packet_length', 'protocol'): 0.5312,
            ('packet_length', 'source_port'): 0.9445,
            ('packet_length', 'destination_port'): 0.9395,
            ('packet_length', 'tcp_flags'): 0.6591,
            ('ttl', 'source_ip'): 0.9304,
            ('ttl', 'destination_ip'): 0.9485,
            ('ttl', 'protocol'): 0.8938,
            ('ttl', 'source_port'): 0.9426,
            ('ttl', 'destination_port'): 0.9339,
            ('ttl', 'tcp_flags'): 0.8847,
            ('source_ip', 'destination_ip'): 0.9548,
            ('source_ip', 'protocol'): 0.9233,
            ('source_ip', 'source_port'): 0.95,
            ('source_ip', 'destination_port'): 0.9456,
            ('source_ip', 'tcp_flags'): 0.9419,
            ('destination_ip', 'protocol'): 0.9422,
            ('destination_ip', 'source_port'): 0.9598,
            ('destination_ip', 'destination_port'): 0.9593,
            ('destination_ip', 'tcp_flags'): 0.9631,
            ('protocol', 'source_port'): 0.8897,
            ('protocol', 'destination_port'): 0.8718,
            ('protocol', 'tcp_flags'): 0.6551,
            ('source_port', 'destination_port'): 0.9682,
            ('source_port', 'tcp_flags'): 0.9217,
            ('destination_port', 'tcp_flags'): 0.91,
        }
        self.result_path = result_path
        self.config = Config()
        self.attack_ratio_threshold = self.config.get_threshold('attack_ratio_threshold')
        self.window_size = self.config.get_window_size()
        self._del_file()
        self.detection_times = []

        self.time_bin_size = self.config.get_time_bin_size()
        self.alpha = self.config.get_threshold('alpha')
        self.beta = self.config.get_threshold('beta')
        self.k = self.config.get_threshold('k')
        self.warmup_steps = self.config.get_threshold('warmup_steps')
        self.dynamic_threshold = DynamicThreshold(self.alpha, self.k, self.warmup_steps)
        self.entropy_sequence = []
        self.entropy_threshold = 0
        self.is_warmup = True
        self.count = 0

        self.cusum_detector = CUSUMDetector(
            warmup_size=10,
            k_multiplier=0.6,
            h_multiplier=12.0,
            reset_after_detection=True,
        )
        self.hw_detector = HoltWintersDetector(
            season_length=12,
            alpha=0.5,
            beta=0.2,
            gamma=0.5,
            anomaly_threshold=3,
            warmup_size=18,
            unilateral=True,
        )
        self.chebyshev_detector = ChebyshevDetector(
            k=2.5,
            window_size=10,
            min_std=0.03,
            warmup_samples=3,
        )

    def _del_file(self):
        for file_path in self.result_path:
            if os.path.exists(file_path):
                os.remove(file_path)

    def sort_entropy_diff_pairs(self, entropies_normal, entropies_attack):
        """Rank feature pairs by the absolute entropy gap from the normal profile."""

        diff_pairs = {}
        for pair in entropies_normal.keys():
            diff = abs(np.mean(entropies_normal[pair] - np.mean(entropies_attack[pair])))
            diff_pairs[pair] = diff
        return sorted(diff_pairs.items(), key=lambda item: item[1], reverse=True)

    def find_key_pair(self, packet_info):
        current_profile = calculate_entropies_for_all_pairs(packet_info)
        sorted_pairs = self.sort_entropy_diff_pairs(self.normal_profile, current_profile)
        entropy_diff_path = self.result_path[2]

        with open(entropy_diff_path, "a") as file:
            file.write("Sorted pairs by entropy difference:\n")
            for pair, diff in sorted_pairs:
                entropy = current_profile.get(pair)
                if entropy is not None:
                    file.write(f"{pair} | {entropy:.4f}\n")
                else:
                    file.write(f"{pair}, Diff: {diff:.4f}, Entropy: Not found\n")
            file.write(f"Key pair is {sorted_pairs[0][0]}\n \n")

        return sorted_pairs[0][0]

    def _prepare_detection_inputs(self, data_dict):
        switch = data_dict.get('switch')
        packets_info = data_dict.get('packets_info', [])

        if not packets_info:
            print(f"[{switch}] No packets to analyze.")
            return None

        cleaned_packets_info, attack_count = clean_pkt_info(packets_info)
        attack_ratio = attack_count / self.window_size
        true_label = 1 if attack_ratio >= self.attack_ratio_threshold else 0
        return cleaned_packets_info, attack_ratio, true_label

    def _select_key_pair(self, cleaned_packets_info, suspicious):
        if suspicious:
            self.key_pair = self.find_key_pair(cleaned_packets_info)
        else:
            self.key_pair = self.DEFAULT_KEY_PAIR

    def _calculate_spatiotemporal_entropy(self, cleaned_packets_info):
        entropy_value = calculate_entropy(cleaned_packets_info, self.key_pair)
        time_entropy = cal_time_entropy(cleaned_packets_info, self.time_bin_size)
        spatiotemporal_entropy = self.beta * entropy_value + (1 - self.beta) * time_entropy
        return entropy_value, time_entropy, spatiotemporal_entropy

    def _handle_threshold_update(
        self,
        spatiotemporal_entropy,
        pkts_per_sec,
        entropy_value,
        time_entropy,
        attack_ratio,
        true_label,
        suspicious,
        start_time,
    ):
        if self.is_warmup:
            print(spatiotemporal_entropy)
            self.entropy_threshold = self.dynamic_threshold.update(spatiotemporal_entropy, pkts_per_sec)
            if self.entropy_threshold is not None:
                self.is_warmup = False
            return

        current_threshold = self.entropy_threshold
        if spatiotemporal_entropy > current_threshold:
            self.entropy_threshold = self.dynamic_threshold.update(spatiotemporal_entropy, pkts_per_sec)
            predicted_label = 0
        else:
            predicted_label = 1

        end_time = time.time()
        detection_delay = end_time - start_time
        self._record_detection_time(detection_delay, predicted_label)
        with open(self.result_path[0], "a") as file:
            file.write(
                f"{entropy_value}, {time_entropy}, {spatiotemporal_entropy}, {current_threshold}, "
                f"{attack_ratio}, {pkts_per_sec}, {predicted_label}, {true_label}, {suspicious}\n"
            )

    def detect(self, data_dict: Dict, suspicious=False, pkts_per_sec=0):
        start_time = time.time()
        try:
            if self.count < 3:
                self.count += 1
                return

            prepared_inputs = self._prepare_detection_inputs(data_dict)
            if prepared_inputs is None:
                return False

            cleaned_packets_info, attack_ratio, true_label = prepared_inputs
            self._select_key_pair(cleaned_packets_info, suspicious)
            entropy_value, time_entropy, spatiotemporal_entropy = self._calculate_spatiotemporal_entropy(
                cleaned_packets_info
            )

            # Alternative thresholding schemes are intentionally kept here as
            # commented references so the experiment can be switched back
            # quickly without re-implementing the call path.
            #
            # result = self.cusum_detector.update(spatiotemporal_entropy)
            # result = self.chebyshev_detector.update(spatiotemporal_entropy)
            # result = self.hw_detector.update(spatiotemporal_entropy)
            #
            # predicted_label = 1 if result['is_anomaly'] else 0
            # end_time = time.time()
            # detection_delay = end_time - start_time
            # self._record_detection_time(detection_delay, predicted_label)
            # with open(self.result_path[0], "a") as file:
            #     file.write(
            #         f"{entropy_value}, {time_entropy}, {spatiotemporal_entropy}, "
            #         f"{attack_ratio}, {pkts_per_sec}, {predicted_label}, "
            #         f"{true_label}, {suspicious}\n"
            #     )

            self._handle_threshold_update(
                spatiotemporal_entropy,
                pkts_per_sec,
                entropy_value,
                time_entropy,
                attack_ratio,
                true_label,
                suspicious,
                start_time,
            )
        except Exception as error:
            print(f"Error in detect: {error}")

    def _record_detection_time(self, delay: float, is_anomaly: int):
        """Persist per-window detection latency without altering the current format."""

        self.detection_times.append(delay)
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")

        with open(self.result_path[1], "a") as file:
            file.write(f"{delay:.6f}, {is_anomaly}, {timestamp}\n")
