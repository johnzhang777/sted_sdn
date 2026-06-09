import numpy as np
import os
import time
from typing import Dict
from utils.clean import clean_pkt_info
from utils.entropy import calculate_entropies_for_all_pairs, calculate_entropy, cal_time_entropy
from config.config import Config
from detect.dynamicThreshold import DynamicThreshold
from detect.cusum import CUSUMDetector
from detect.holtWinters import HoltWintersDetector
from detect.chebyshev import ChebyshevDetector

class Detector:
    def __init__(self, result_path=["./detect/detection_results.txt", "./detect/detection_time.txt", "./log/entropy_diff.txt"]):
        self.columns = ["source_ip", "destination_ip", "source_port", "destination_port", "protocol", "packet_length", "ttl", "tcp_flags"]
        self.enouth = 0
        self.key_pair = None
        self.normal_profile = {('packet_length', 'ttl'): 0.881, ('packet_length', 'source_ip'): 0.9463, ('packet_length', 'destination_ip'): 0.9693, ('packet_length', 'protocol'): 0.5312, ('packet_length', 'source_port'): 0.9445, ('packet_length', 'destination_port'): 0.9395, ('packet_length', 'tcp_flags'): 0.6591, ('ttl', 'source_ip'): 0.9304, ('ttl', 'destination_ip'): 0.9485, ('ttl', 'protocol'): 0.8938, ('ttl', 'source_port'): 0.9426, ('ttl', 'destination_port'): 0.9339, ('ttl', 'tcp_flags'): 0.8847, ('source_ip', 'destination_ip'): 0.9548, ('source_ip', 'protocol'): 0.9233, ('source_ip', 'source_port'): 0.95, ('source_ip', 'destination_port'): 0.9456, ('source_ip', 'tcp_flags'): 0.9419, ('destination_ip', 'protocol'): 0.9422, ('destination_ip', 'source_port'): 0.9598, ('destination_ip', 'destination_port'): 0.9593, ('destination_ip', 'tcp_flags'): 0.9631, ('protocol', 'source_port'): 0.8897, ('protocol', 'destination_port'): 0.8718, ('protocol', 'tcp_flags'): 0.6551, ('source_port', 'destination_port'): 0.9682, ('source_port', 'tcp_flags'): 0.9217, ('destination_port', 'tcp_flags'): 0.91}
        # self.normal_profile = {('packet_length', 'ttl'): 0.8396, ('packet_length', 'source_ip'): 0.894, ('packet_length', 'destination_ip'): 0.9127, ('packet_length', 'source_port'): 0.8879, ('packet_length', 'destination_port'): 0.8886, ('packet_length', 'tcp_flags'): 0.6482, ('ttl', 'source_ip'): 0.8833, ('ttl', 'destination_ip'): 0.8987, ('ttl', 'source_port'): 0.8896, ('ttl', 'destination_port'): 0.8833, ('ttl', 'tcp_flags'): 0.8473, ('source_ip', 'destination_ip'): 0.9021, ('source_ip', 'source_port'): 0.8934, ('source_ip', 'destination_port'): 0.8921, ('source_ip', 'tcp_flags'): 0.8934, ('destination_ip', 'source_port'): 0.9014, ('destination_ip', 'destination_port'): 0.9033, ('destination_ip', 'tcp_flags'): 0.9108, ('source_port', 'destination_port'): 0.9057, ('source_port', 'tcp_flags'): 0.8669, ('destination_port', 'tcp_flags'): 0.8671}
        # self.normal_profile = {('packet_length', 'ttl', 'source_ip'): 0.91, ('packet_length', 'ttl', 'destination_ip'): 0.92, ('packet_length', 'ttl', 'protocol'): 0.88, ('packet_length', 'ttl', 'source_port'): 0.92, ('packet_length', 'ttl', 'destination_port'): 0.92, ('packet_length', 'source_ip', 'destination_ip'): 0.92, ('packet_length', 'source_ip', 'protocol'): 0.91, ('packet_length', 'source_ip', 'source_port'): 0.92, ('packet_length', 'source_ip', 'destination_port'): 0.92, ('packet_length', 'destination_ip', 'protocol'): 0.92, ('packet_length', 'destination_ip', 'source_port'): 0.92, ('packet_length', 'destination_ip', 'destination_port'): 0.92, ('packet_length', 'protocol', 'source_port'): 0.91, ('packet_length', 'protocol', 'destination_port'): 0.91, ('packet_length', 'source_port', 'destination_port'): 0.92, ('ttl', 'source_ip', 'destination_ip'): 0.91, ('ttl', 'source_ip', 'protocol'): 0.9, ('ttl', 'source_ip', 'source_port'): 0.91, ('ttl', 'source_ip', 'destination_port'): 0.91, ('ttl', 'destination_ip', 'protocol'): 0.91, ('ttl', 'destination_ip', 'source_port'): 0.91, ('ttl', 'destination_ip', 'destination_port'): 0.91, ('ttl', 'protocol', 'source_port'): 0.9, ('ttl', 'protocol', 'destination_port'): 0.9, ('ttl', 'source_port', 'destination_port'): 0.91, ('source_ip', 'destination_ip', 'protocol'): 0.91, ('source_ip', 'destination_ip', 'source_port'): 0.91, ('source_ip', 'destination_ip', 'destination_port'): 0.91, ('source_ip', 'protocol', 'source_port'): 0.91, ('source_ip', 'protocol', 'destination_port'): 0.9, ('source_ip', 'source_port', 'destination_port'): 0.91, ('destination_ip', 'protocol', 'source_port'): 0.91, ('destination_ip', 'protocol', 'destination_port'): 0.91, ('destination_ip', 'source_port', 'destination_port'): 0.91, ('protocol', 'source_port', 'destination_port'): 0.91}
        self.result_path = result_path
        self.config = Config()
        self.attack_ratio_threshold = self.config.get_threshold('attack_ratio_threshold')
        self.window_size = self.config.get_window_size()
        self._del_file()
        self.detection_times = []  # 存储每次检测的延迟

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

        # 初始化CUSUM检测器（低耦合）
        self.cusum_detector = CUSUMDetector(
            warmup_size=10,       # 增加预热数据量，提高基准稳定性
            k_multiplier=0.6,     # k越小对攻击越敏感
            h_multiplier=12.0,     # h越小对攻击越敏感
            reset_after_detection=True  # 检测后重置，避免连续误报
        )

        # 退化为双重指数平滑（Holt方法）
        self.hw_detector = HoltWintersDetector(
            season_length=12,
            alpha=0.5,
            beta=0.2,
            gamma=0.5,
            anomaly_threshold=3,   # 可调：越低越敏感
            warmup_size=18,
            unilateral=True          # 必须设为 True（针对熵下降）
        )

        self.chebyshev_detector = ChebyshevDetector(
            k=2.5,              # k越小越敏感
            window_size=10,     # 快速响应突发
            min_std=0.03,       # 防止 std 过小
            warmup_samples=3    # 快速进入检测状态
        )


    def _del_file(self):
        for file in self.result_path:
            if os.path.exists(file):
                os.remove(file)
    
    def sort_entropy_diff_pairs(self, entropies_normal, entropies_attack):
        """
        按熵值差异排序字段对。
        
        参数：
        - entropies_normal: dict, 正常流量的字段对熵值
        - entropies_attack: dict, 攻击流量的字段对熵值
        
        返回：
        - sorted_pairs: list, 按熵值差异排序的字段对列表
        """
        diff_pairs = {}
        for pair in entropies_normal.keys():
            diff = abs(np.mean(entropies_normal[pair] - np.mean(entropies_attack[pair])))
            diff_pairs[pair] = diff
        sorted_pairs = sorted(diff_pairs.items(), key=lambda x: x[1], reverse=True)
        return sorted_pairs
    
    def find_key_pair(self, packet_info):
        current_profile = calculate_entropies_for_all_pairs(packet_info)
        
        # 按熵值差异排序字段对
        sorted_pairs = self.sort_entropy_diff_pairs(self.normal_profile, current_profile)
        entropy_diff = self.result_path[2]

        with open(entropy_diff, "a") as f:
                f.write(f"Sorted pairs by entropy difference:\n")
                for pair, diff in sorted_pairs:
                    entropy = current_profile.get(pair)
                    if entropy is not None:
                        f.write(f"{pair} | {entropy:.4f}\n")
                    else:
                        f.write(f"{pair}, Diff: {diff:.4f}, Entropy: Not found\n")
                f.write(f"Key pair is {sorted_pairs[0][0]}\n \n")
                f.close()
        # return ('destination_ip', 'destination_port')
        return sorted_pairs[0][0]

    def detect(self, data_dict: Dict, suspicious=False, pkts_per_sec=0):
        """
        根据熵值检测是否存在DDoS攻击。
        :param data_dict: 来自交换机的数据字典，包括交换机名和数据包信息。
        :return: 检测结果，是否存在DDoS攻击。
        """

        start_time = time.time()  # 开始计时
        try:
            # 舍弃前三个不稳定的窗口
            if self.count<3:
                self.count += 1
                return

            switch = data_dict.get('switch')
            packets_info = data_dict.get('packets_info', [])

            if not packets_info:
                print(f"[{switch}] No packets to analyze.")
                return False
            
            cleaned_packets_info, attack_count = clean_pkt_info(packets_info)
            attack_ratio = attack_count / self.window_size
            true_label = 1 if attack_ratio >= self.attack_ratio_threshold else 0

            
            if suspicious:
                self.key_pair = self.find_key_pair(cleaned_packets_info)
            else:
                # self.key_pair = ('destination_ip', 'protocol')
                self.key_pair = ('destination_ip', 'destination_port')
            # self.key_pair = ('destination_ip', 'destination_port')

            # start_time = time.time()
            entropy_value = calculate_entropy(cleaned_packets_info, self.key_pair)
            time_entropy = cal_time_entropy(cleaned_packets_info, self.time_bin_size)
            spatiotemporal_entropy = self.beta*entropy_value + (1-self.beta)*time_entropy
            # entropy_time_point = time.time()

            # 使用CUSUM检测器进行异常检测
            # result = self.cusum_detector.update(spatiotemporal_entropy)

            # # 使用切比雪夫检测器进行异常检测
            # result = self.chebyshev_detector.update(spatiotemporal_entropy)

            # # # 使用Holt-Winters检测器进行异常检测
            # result = self.hw_detector.update(spatiotemporal_entropy)
            
            # # # # 确定预测标签
            # predicted_label = 1 if result['is_anomaly'] else 0

            # end_time = time.time()  # 结束计时
            # detection_delay = end_time - start_time
            # self._record_detection_time(detection_delay, predicted_label)

            # with open(self.result_path[0], "a") as f:
            #         f.write(f"{entropy_value}, {time_entropy}, {spatiotemporal_entropy}, {attack_ratio}, {pkts_per_sec}, {predicted_label}, {true_label}, {suspicious}\n")
            #         f.close()

            if self.is_warmup:
                print(spatiotemporal_entropy)
                self.entropy_threshold = self.dynamic_threshold.update(spatiotemporal_entropy, pkts_per_sec)
                if self.entropy_threshold is not None:
                    self.is_warmup = False
            else:
                current_threshold = self.entropy_threshold
                # current_threshold = 0.6 # this line is for using static threshold
                if spatiotemporal_entropy > current_threshold:
                    self.entropy_threshold = self.dynamic_threshold.update(spatiotemporal_entropy, pkts_per_sec)
                    predicted_label = 0
                else:
                    predicted_label = 1
                end_time = time.time()  # 结束计时
                detection_delay = end_time - start_time
                self._record_detection_time(detection_delay, predicted_label)
                with open(self.result_path[0], "a") as f:
                    f.write(f"{entropy_value}, {time_entropy}, {spatiotemporal_entropy}, {current_threshold}, {attack_ratio}, {pkts_per_sec}, {predicted_label}, {true_label}, {suspicious}\n")
                    f.close()
        except Exception as e:
            print(f"Error in detect: {e}")
    
    def _record_detection_time(self, delay: float, is_anomaly: int):
        """记录单次检测时间到文件和内存"""
        # 更新内存统计
        self.detection_times.append(delay)
        
        # 写入文件
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        
        with open(self.result_path[1], "a") as f:
            f.write(f"{delay:.6f}, {is_anomaly}, {timestamp}\n")