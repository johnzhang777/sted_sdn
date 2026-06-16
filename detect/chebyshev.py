from collections import deque
from typing import Dict

import numpy as np


class ChebyshevDetector:
    """Robust one-sided detector based on running mean and standard deviation."""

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

        if len(self.buffer) < self.warmup_samples:
            self.buffer.append(value)
            return {
                'is_anomaly': False,
                'value': value,
                'mean': float(np.mean(self.buffer)),
                'std': 0.0,
                'method': 'chebyshev_robust',
                'is_warmup': True,
            }

        mean_val = float(np.mean(self.buffer))
        std_val = max(float(np.std(self.buffer)), self.min_std)
        is_anomaly = (mean_val - value) > self.k * std_val

        if not is_anomaly:
            self.buffer.append(value)
        else:
            self.detection_count += 1

        return {
            'is_anomaly': is_anomaly,
            'value': value,
            'mean': mean_val,
            'std': std_val,
            'k': self.k,
            'method': 'chebyshev_robust',
            'is_warmup': False,
        }
