import numpy as np
from typing import List, Deque
from collections import deque

class HoltWintersDetector:
    """
    Holt-Winters 指数平滑异常检测器（抗污染 + 单侧检测优化版）
    
    特点：
    - 仅使用非异常点更新模型（防止持续攻击导致模型漂移）
    - 默认启用「单侧检测」：只对「实际值显著低于预测值」报警（适合 dst_ip 熵下降场景）
    - 预热后自动切换到检测模式
    - 异常点不参与残差统计和模型参数更新
    """

    def __init__(self,
                 season_length: int = 12,
                 alpha: float = 0.5,
                 beta: float = 0.2,
                 gamma: float = 0.5,
                 anomaly_threshold: float = 1.5,
                 warmup_size: int = 18,
                 unilateral: bool = True):  # 新增：是否单侧检测
        """
        初始化检测器
        
        Parameters:
            unilateral (bool): 
                True → 只检测「实际值 << 预测值」（适用于熵下降型攻击）
                False → 双向检测（传统 abs(residual)）
        """
        self.season_length = season_length
        self.alpha = alpha
        self.beta = beta
        self.gamma = gamma
        self.anomaly_threshold = anomaly_threshold
        self.warmup_size = warmup_size
        self.unilateral = unilateral

        # 状态变量
        self.is_warmup = True
        self.data_points: List[float] = []
        self.level = 0.0
        self.trend = 0.0
        self.seasonal: List[float] = [0.0] * season_length

        # 仅记录非异常残差，用于计算标准差
        self.non_anomalous_residuals: Deque[float] = deque(maxlen=30)

        # 统计信息
        self.prediction_std = 1.0
        self.detection_count = 0
        self.total_samples = 0

    def update(self, value: float) -> dict:
        """更新并检测"""
        self.total_samples += 1
        self.data_points.append(value)

        if self.is_warmup:
            return self._warmup_update(value)
        else:
            return self._detection_update(value)

    def _warmup_update(self, value: float) -> dict:
        """预热阶段：收集数据但不检测"""
        if len(self.data_points) >= self.warmup_size:
            self._initialize_model()
            self.is_warmup = False
            # print(f"Holt-Winters 预热完成，季节周期: {self.season_length}")

        return {
            'is_anomaly': False,
            'current_value': value,
            'predicted_value': value,
            'residual': 0.0,
            'z_score': 0.0,
            'is_warmup': True
        }

    def _initialize_model(self):
        """鲁棒初始化 level, trend, seasonal"""
        n = len(self.data_points)
        if n < self.season_length:
            self.level = np.mean(self.data_points)
            self.trend = 0.0
            return

        # 初始化 level 和 trend
        cycles = n // self.season_length
        if cycles >= 2:
            first_avg = np.mean(self.data_points[:self.season_length])
            second_avg = np.mean(self.data_points[self.season_length:2 * self.season_length])
            self.level = first_avg
            self.trend = (second_avg - first_avg) / self.season_length
        else:
            self.level = np.mean(self.data_points[:self.season_length])
            self.trend = 0.0

        # 初始化 seasonal components
        self.seasonal = [0.0] * self.season_length
        detrended = []
        for i in range(min(n, 2 * self.season_length)):
            trend_val = self.trend * i
            detrended.append(self.data_points[i] - (self.level + trend_val))

        for i in range(self.season_length):
            vals = [detrended[j] for j in range(i, len(detrended), self.season_length)]
            if vals:
                self.seasonal[i] = np.mean(vals)

    def _detection_update(self, value: float) -> dict:
        """检测阶段：仅非异常点更新模型"""
        t = len(self.data_points) - 1
        season_index = t % self.season_length

        # 基于当前干净模型做预测
        prediction = self.level + self.trend + self.seasonal[season_index]
        residual = value - prediction

        # 使用非异常残差估计标准差
        if len(self.non_anomalous_residuals) > 1:
            self.prediction_std = float(np.std(self.non_anomalous_residuals))
        else:
            self.prediction_std = 1.0

        # 关键：单侧 or 双向？
        if self.unilateral:
            # 只关心“实际值远低于预测值” → residual 为负且绝对值大
            deviation = prediction - value  # 正数表示“比预期低”
            z_score = deviation / max(1e-6, self.prediction_std)
            is_anomaly = z_score > self.anomaly_threshold
        else:
            z_score = abs(residual) / max(1e-6, self.prediction_std)
            is_anomaly = z_score > self.anomaly_threshold

        # ✅ 核心逻辑：只有非异常点才更新模型和残差历史！
        if not is_anomaly:
            self.non_anomalous_residuals.append(residual)
            self._update_parameters(value, season_index, self.alpha, self.beta, self.gamma)
        # else: 异常点被丢弃，模型保持不变

        if is_anomaly:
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
            'is_warmup': False
        }

    def _update_parameters(self, value: float, season_index: int,
                          alpha: float, beta: float, gamma: float):
        """更新 Holt-Winters 三要素"""
        old_level = self.level
        old_trend = self.trend
        old_seasonal = self.seasonal[season_index]

        self.level = alpha * (value - old_seasonal) + (1 - alpha) * (old_level + old_trend)
        self.trend = beta * (self.level - old_level) + (1 - beta) * old_trend
        self.seasonal[season_index] = gamma * (value - self.level) + (1 - gamma) * old_seasonal

    def get_stats(self) -> dict:
        """获取内部状态统计"""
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
        """重置检测器状态"""
        self.is_warmup = True
        self.data_points.clear()
        self.non_anomalous_residuals.clear()
        self.level = 0.0
        self.trend = 0.0
        self.seasonal = [0.0] * self.season_length
        self.detection_count = 0
        self.total_samples = 0