# chebyshev_detector.py
import numpy as np
from collections import deque
from typing import Dict

class ChebyshevDetector:
    def __init__(self, k=1.2, window_size=15, min_std=0.03, warmup_samples=6):
        self.k = k
        self.window_size = window_size
        self.min_std = min_std
        self.warmup_samples = warmup_samples
        self.buffer = deque(maxlen=window_size)
        self.total_samples = 0
        self.detection_count = 0

    def update(self, value: float) -> Dict:
        self.total_samples += 1

        # 预热阶段：无条件学习
        if len(self.buffer) < self.warmup_samples:
            self.buffer.append(value)
            return {
                'is_anomaly': False,
                'value': value,
                'mean': float(np.mean(self.buffer)),
                'std': 0.0,
                'method': 'chebyshev_robust',
                'is_warmup': True
            }

        # 用当前 buffer（仅含正常数据）计算统计量
        mean_val = float(np.mean(self.buffer))
        std_val = max(float(np.std(self.buffer)), self.min_std)

        # 单侧检测：是否显著低于正常均值？
        is_anomaly = (mean_val - value) > self.k * std_val

        # 关键：只有正常点才加入 buffer，保护模型
        if not is_anomaly:
            self.buffer.append(value)

        if is_anomaly:
            self.detection_count += 1

        return {
            'is_anomaly': is_anomaly,
            'value': value,
            'mean': mean_val,
            'std': std_val,
            'k': self.k,
            'method': 'chebyshev_robust',
            'is_warmup': False
        }