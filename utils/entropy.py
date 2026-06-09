import numpy as np
import math
from itertools import combinations
from collections import Counter

def calculate_entropy(packet_info, column_pair):
    try:
        pair_data = []
        for data_item in packet_info:
            if not isinstance(data_item, list):
                data_item = [data_item]
            tuple_of_data = tuple(data_item[0][column] for column in column_pair)
            pair_data.append(tuple_of_data)

        total = len(pair_data)
        if total == 0:
            return 0.0

        counter = Counter(pair_data)
        probabilities = [count / total for count in counter.values()]
        entropy = -sum(p * math.log2(p) for p in probabilities)
        if len(counter) == 1:
            return 0.0
        normalized_entropy = entropy / math.log2(len(counter))
        return normalized_entropy
    except Exception as e:
        print(f"An error occurred in calculate entropy: {e}")
        return 0.0

def calculate_entropies_for_all_pairs(packet_info, columns = ['packet_length', 'ttl', 'source_ip', 'destination_ip', 
               'protocol', 'source_port', 'destination_port', 'tcp_flags']):
    result = {}
    for column_pair in combinations(columns, 2):  # 遍历所有可能的列对组合
        entropy_values = calculate_entropy(packet_info, column_pair)
        result[column_pair] = entropy_values
    return result

def cal_time_entropy(window, time_bin_size):
    """
    计算窗口内数据包到达时间间隔的熵值。
    
    参数：
      - window: 数据包列表，每个包包含 'timestamp' 字段
      - time_bin_size: 时间间隔离散化的bin大小(秒), 用于减少浮点误差
      
    返回：
      - 时间间隔熵
    """
    if len(window) < 2:
        print("Insufficient data for calculating time entropy.")
        return 0.0
    # 计算连续包的时间差
    time_differences = [window[i]['timestamp'] - window[i-1]['timestamp'] for i in range(1, len(window))]
    # 离散化时间差（例如四舍五入到time_bin_size的倍数）
    binned_diffs = [round(td / time_bin_size) * time_bin_size for td in time_differences]

    counts = Counter(binned_diffs)
    total = len(binned_diffs)
    entropy = 0.0
    probabilities = [count / total for count in counts.values()]
    entropy = -sum(p * math.log2(p) for p in probabilities)
    normalized_entropy = entropy / math.log2(len(counts))
    
    return normalized_entropy