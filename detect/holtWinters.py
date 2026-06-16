from collections import deque
from typing import Deque, List

import numpy as np


class HoltWintersDetector:
    """
    Holt-Winters anomaly detector tuned for the paper's entropy stream.

    The detector models level, trend and seasonality during warmup. Once
    initialized, only windows classified as normal are allowed to update the
    model. This keeps sustained attacks from polluting the baseline and is the
    key reason this implementation remains stable in long attack segments.
    """

    def __init__(
        self,
        season_length: int = 12,
        alpha: float = 0.5,
        beta: float = 0.2,
        gamma: float = 0.5,
        anomaly_threshold: float = 1.5,
        warmup_size: int = 18,
        unilateral: bool = True,
    ):
        self.season_length = season_length
        self.alpha = alpha
        self.beta = beta
        self.gamma = gamma
        self.anomaly_threshold = anomaly_threshold
        self.warmup_size = warmup_size
        self.unilateral = unilateral
        self.is_warmup = True
        self.data_points: List[float] = []
        self.level = 0.0
        self.trend = 0.0
        self.seasonal: List[float] = [0.0] * season_length
        self.non_anomalous_residuals: Deque[float] = deque(maxlen=30)
        self.prediction_std = 1.0
        self.detection_count = 0
        self.total_samples = 0

    def update(self, value: float) -> dict:
        self.total_samples += 1
        self.data_points.append(value)

        if self.is_warmup:
            return self._warmup_update(value)
        return self._detection_update(value)

    def _warmup_update(self, value: float) -> dict:
        if len(self.data_points) >= self.warmup_size:
            self._initialize_model()
            self.is_warmup = False

        return {
            'is_anomaly': False,
            'current_value': value,
            'predicted_value': value,
            'residual': 0.0,
            'z_score': 0.0,
            'is_warmup': True,
        }

    def _initialize_model(self):
        n_points = len(self.data_points)
        if n_points < self.season_length:
            self.level = np.mean(self.data_points)
            self.trend = 0.0
            return

        cycles = n_points // self.season_length
        if cycles >= 2:
            first_avg = np.mean(self.data_points[:self.season_length])
            second_avg = np.mean(self.data_points[self.season_length:2 * self.season_length])
            self.level = first_avg
            self.trend = (second_avg - first_avg) / self.season_length
        else:
            self.level = np.mean(self.data_points[:self.season_length])
            self.trend = 0.0

        self.seasonal = [0.0] * self.season_length
        detrended = []
        for index in range(min(n_points, 2 * self.season_length)):
            trend_value = self.trend * index
            detrended.append(self.data_points[index] - (self.level + trend_value))

        for index in range(self.season_length):
            values = [detrended[position] for position in range(index, len(detrended), self.season_length)]
            if values:
                self.seasonal[index] = np.mean(values)

    def _detection_update(self, value: float) -> dict:
        time_index = len(self.data_points) - 1
        season_index = time_index % self.season_length
        prediction = self.level + self.trend + self.seasonal[season_index]
        residual = value - prediction

        if len(self.non_anomalous_residuals) > 1:
            self.prediction_std = float(np.std(self.non_anomalous_residuals))
        else:
            self.prediction_std = 1.0

        if self.unilateral:
            deviation = prediction - value
            z_score = deviation / max(1e-6, self.prediction_std)
            is_anomaly = z_score > self.anomaly_threshold
        else:
            z_score = abs(residual) / max(1e-6, self.prediction_std)
            is_anomaly = z_score > self.anomaly_threshold

        if not is_anomaly:
            self.non_anomalous_residuals.append(residual)
            self._update_parameters(value, season_index, self.alpha, self.beta, self.gamma)
        else:
            self.detection_count += 1

        return {
            'is_anomaly': is_anomaly,
            'current_value': value,
            'predicted_value': prediction,
            'residual': residual,
            'z_score': z_score,
            'level': self.level,
            'trend': self.trend,
            'seasonal_factor': self.seasonal[season_index],
            'prediction_std': self.prediction_std,
            'anomaly_threshold': self.anomaly_threshold,
            'unilateral': self.unilateral,
            'is_warmup': False,
        }

    def _update_parameters(self, value: float, season_index: int, alpha: float, beta: float, gamma: float):
        old_level = self.level
        old_trend = self.trend
        old_seasonal = self.seasonal[season_index]

        self.level = alpha * (value - old_seasonal) + (1 - alpha) * (old_level + old_trend)
        self.trend = beta * (self.level - old_level) + (1 - beta) * old_trend
        self.seasonal[season_index] = gamma * (value - self.level) + (1 - gamma) * old_seasonal

    def get_stats(self) -> dict:
        detection_rate = self.detection_count / max(1, self.total_samples)
        return {
            'total_samples': self.total_samples,
            'detection_count': self.detection_count,
            'detection_rate': detection_rate,
            'is_ready': not self.is_warmup,
            'level': self.level,
            'trend': self.trend,
            'prediction_std': self.prediction_std,
            'buffer_size': len(self.non_anomalous_residuals),
        }

    def reset(self):
        self.is_warmup = True
        self.data_points.clear()
        self.non_anomalous_residuals.clear()
        self.level = 0.0
        self.trend = 0.0
        self.seasonal = [0.0] * self.season_length
        self.detection_count = 0
        self.total_samples = 0
