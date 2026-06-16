import numpy as np


class DynamicThreshold:
    """EWMA-based adaptive threshold used by the main detector."""

    def __init__(self, alpha, k, warmup_steps):
        if alpha <= 0 or alpha >= 1:
            raise ValueError("alpha must be between 0 and 1")

        self.alpha = alpha
        self.k = k
        self.warmup_steps = warmup_steps
        self.ema = None
        self.ema_squared = None
        self.entropy_buffer = []
        self.prev_threshold = None

    def _update_warmup_statistics(self, entropy):
        self.entropy_buffer.append(entropy)
        if len(self.entropy_buffer) < self.warmup_steps:
            return None

        if len(self.entropy_buffer) == self.warmup_steps:
            self.ema = np.mean(self.entropy_buffer)
            self.ema_squared = np.mean([value ** 2 for value in self.entropy_buffer])

    def _calculate_threshold(self, entropy):
        self.ema = self.alpha * entropy + (1 - self.alpha) * self.ema
        self.ema_squared = self.alpha * (entropy ** 2) + (1 - self.alpha) * self.ema_squared

        variance = self.ema_squared - (self.ema ** 2)
        variance = max(variance, 0)
        std = np.sqrt(variance)
        return max(self.ema - self.k * std, 0)

    def update(self, entropy, pkts_per_sec):
        if len(self.entropy_buffer) < self.warmup_steps:
            warmup_result = self._update_warmup_statistics(entropy)
            if warmup_result is None and len(self.entropy_buffer) < self.warmup_steps:
                return None

        threshold = self._calculate_threshold(entropy)
        if self.prev_threshold:
            if pkts_per_sec > 800:
                return self.prev_threshold if threshold < self.prev_threshold else threshold

            if (self.prev_threshold - threshold) / self.prev_threshold > 0.1:
                threshold = self.prev_threshold * 0.9

        self.prev_threshold = threshold
        return threshold
