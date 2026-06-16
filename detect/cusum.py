from typing import List, Optional

import numpy as np


class CUSUMDetector:
    """CUSUM detector for spotting downward shifts in entropy-like signals."""

    def __init__(
        self,
        warmup_size: int = 30,
        k_multiplier: float = 0.5,
        h_multiplier: float = 5.0,
        reset_after_detection: bool = False,
    ):
        self.warmup_size = warmup_size
        self.k_multiplier = k_multiplier
        self.h_multiplier = h_multiplier
        self.reset_after_detection = reset_after_detection
        self.is_warmup = True
        self.normal_values: List[float] = []
        self.mu0: float = 0.0
        self.sigma: float = 1.0
        self.cusum_upper: float = 0.0
        self.cusum_lower: float = 0.0
        self.h_threshold: float = 5.0
        self.detection_count: int = 0
        self.total_samples: int = 0

    def update(self, value: float) -> dict:
        self.total_samples += 1
        if self.is_warmup:
            return self._warmup_update(value)
        return self._detection_update(value)

    def _warmup_update(self, value: float) -> dict:
        self.normal_values.append(value)

        if len(self.normal_values) >= self.warmup_size:
            self.is_warmup = False
            self.mu0 = np.mean(self.normal_values)
            self.sigma = np.std(self.normal_values) if len(self.normal_values) > 1 else 1.0
            self.h_threshold = self.h_multiplier * self.sigma

            print(
                f"CUSUM warmup complete: mu0={self.mu0:.4f}, sigma={self.sigma:.4f}, "
                f"h_threshold={self.h_threshold:.4f}"
            )

        return {
            'is_anomaly': False,
            'current_value': value,
            'mu0': self.mu0,
            'cusum_upper': 0.0,
            'cusum_lower': 0.0,
            'h_threshold': self.h_threshold,
            'is_warmup': True,
            'message': f"Warmup ({len(self.normal_values)}/{self.warmup_size})",
        }

    def _detection_update(self, value: float) -> dict:
        k = self.k_multiplier * self.sigma
        self.cusum_upper = max(0, self.cusum_upper + (self.mu0 - value - k))
        self.cusum_lower = max(0, self.cusum_lower + (value - self.mu0 - k))
        is_anomaly = self.cusum_upper > self.h_threshold

        if is_anomaly:
            self.detection_count += 1
            if self.reset_after_detection:
                self.cusum_upper = 0.0
                self.cusum_lower = 0.0

        return {
            'is_anomaly': is_anomaly,
            'current_value': value,
            'mu0': self.mu0,
            'cusum_upper': self.cusum_upper,
            'cusum_lower': self.cusum_lower,
            'h_threshold': self.h_threshold,
            'is_warmup': False,
            'message': "Anomaly detected" if is_anomaly else "Normal",
        }

    def reset(self):
        self.is_warmup = True
        self.normal_values = []
        self.mu0 = 0.0
        self.sigma = 1.0
        self.cusum_upper = 0.0
        self.cusum_lower = 0.0
        self.detection_count = 0
        self.total_samples = 0

    def get_stats(self) -> dict:
        return {
            'total_samples': self.total_samples,
            'detection_count': self.detection_count,
            'detection_rate': self.detection_count / max(1, self.total_samples - self.warmup_size),
            'is_ready': not self.is_warmup,
            'mu0': self.mu0,
            'sigma': self.sigma,
            'h_threshold': self.h_threshold,
        }

    def set_parameters(self, mu0: Optional[float] = None, sigma: Optional[float] = None):
        if mu0 is not None:
            self.mu0 = mu0
        if sigma is not None:
            self.sigma = sigma
            self.h_threshold = self.h_multiplier * sigma
        if mu0 is not None or sigma is not None:
            self.is_warmup = False
