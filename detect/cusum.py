import numpy as np
from typing import List, Optional

class CUSUMDetector:
    """
    CUSUM（累积和）异常检测器
    用于检测时间序列数据的均值漂移
    """
    
    def __init__(self, warmup_size: int = 30, k_multiplier: float = 0.5, 
                 h_multiplier: float = 5.0, reset_after_detection: bool = False):
        """
        初始化CUSUM检测器
        
        Args:
            warmup_size: 预热阶段数据点数量
            k_multiplier: 参考值k的乘数（k = k_multiplier * sigma）
            h_multiplier: 决策阈值h的乘数（h = h_multiplier * sigma）
            reset_after_detection: 检测到异常后是否重置CUSUM统计量
        """
        self.warmup_size = warmup_size
        self.k_multiplier = k_multiplier
        self.h_multiplier = h_multiplier
        self.reset_after_detection = reset_after_detection
        
        # 状态变量
        self.is_warmup = True
        self.normal_values: List[float] = []
        self.mu0: float = 0.0  # 目标均值
        self.sigma: float = 1.0  # 标准差
        self.cusum_upper: float = 0.0  # 上累积和（检测值降低）
        self.cusum_lower: float = 0.0  # 下累积和（检测值升高）
        self.h_threshold: float = 5.0  # 决策阈值
        
        # 统计信息
        self.detection_count: int = 0
        self.total_samples: int = 0
    
    def update(self, value: float) -> dict:
        """
        更新CUSUM检测器并返回检测结果
        
        Args:
            value: 当前时间序列值
            
        Returns:
            dict: 包含检测结果和统计信息的字典
        """
        self.total_samples += 1
        
        if self.is_warmup:
            return self._warmup_update(value)
        else:
            return self._detection_update(value)
    
    def _warmup_update(self, value: float) -> dict:
        """预热阶段更新"""
        self.normal_values.append(value)
        
        # 检查是否结束预热
        if len(self.normal_values) >= self.warmup_size:
            self.is_warmup = False
            self.mu0 = np.mean(self.normal_values)
            self.sigma = np.std(self.normal_values) if len(self.normal_values) > 1 else 1.0
            self.h_threshold = self.h_multiplier * self.sigma
            
            print(f"CUSUM预热完成: mu0={self.mu0:.4f}, sigma={self.sigma:.4f}, "
                  f"h_threshold={self.h_threshold:.4f}")
        
        return {
            'is_anomaly': False,
            'current_value': value,
            'mu0': self.mu0,
            'cusum_upper': 0.0,
            'cusum_lower': 0.0,
            'h_threshold': self.h_threshold,
            'is_warmup': True,
            'message': f"预热中 ({len(self.normal_values)}/{self.warmup_size})"
        }
    
    def _detection_update(self, value: float) -> dict:
        """检测阶段更新"""
        # 计算参考值k
        k = self.k_multiplier * self.sigma
        
        # 更新CUSUM统计量
        # 上累积和：检测值降低（对于DDoS，熵值降低表示攻击）
        self.cusum_upper = max(0, self.cusum_upper + (self.mu0 - value - k))
        # 下累积和：检测值升高（恢复正常）
        self.cusum_lower = max(0, self.cusum_lower + (value - self.mu0 - k))
        
        # 检测异常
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
            'message': f"检测到异常" if is_anomaly else "正常"
        }
    
    def reset(self):
        """重置检测器状态"""
        self.is_warmup = True
        self.normal_values = []
        self.mu0 = 0.0
        self.sigma = 1.0
        self.cusum_upper = 0.0
        self.cusum_lower = 0.0
        self.detection_count = 0
        self.total_samples = 0
    
    def get_stats(self) -> dict:
        """获取检测器统计信息"""
        return {
            'total_samples': self.total_samples,
            'detection_count': self.detection_count,
            'detection_rate': self.detection_count / max(1, self.total_samples - self.warmup_size),
            'is_ready': not self.is_warmup,
            'mu0': self.mu0,
            'sigma': self.sigma,
            'h_threshold': self.h_threshold
        }
    
    def set_parameters(self, mu0: Optional[float] = None, sigma: Optional[float] = None):
        """
        手动设置参数（用于从外部加载预训练参数）
        
        Args:
            mu0: 目标均值
            sigma: 标准差
        """
        if mu0 is not None:
            self.mu0 = mu0
        if sigma is not None:
            self.sigma = sigma
            self.h_threshold = self.h_multiplier * sigma
        
        if mu0 is not None or sigma is not None:
            self.is_warmup = False