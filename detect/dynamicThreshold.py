import numpy as np
from config.config import Config

class DynamicThreshold:
    """
    基于指数加权平均（EWMA）的熵值动态阈值检测类
    功能：输入当前窗口的熵值，实时更新阈值
    """
    
    def __init__(self, alpha, k, warmup_steps):
        """
        初始化参数：
        - alpha: 平滑因子 (0 < alpha < 1)
        - k: 阈值系数(如3σ原则)
        - warmup_steps: 冷启动步数(前x个熵值用简单平均初始化)
        """
        if alpha <= 0 or alpha >= 1:
            raise ValueError("alpha must be between 0 and 1")
        self.alpha = alpha
        self.k = k
        self.warmup_steps = warmup_steps
        
        # 内部状态
        self.ema = None          # 熵值的指数加权均值
        self.ema_squared = None # 熵值平方的指数加权均值
        self.entropy_buffer = []  # 冷启动阶段的熵值缓存
        self.prev_threshold = None
        
    def update(self, entropy, pkts_per_sec):
        """
        输入当前窗口的熵值，返回动态阈值
        - entropy: 数值类型，表示最新窗口的熵值
        - 返回值: 当前阈值
        """
        # 冷启动阶段：缓存数据，使用简单平均初始化EMA
        if len(self.entropy_buffer) < self.warmup_steps:
            self.entropy_buffer.append(entropy)
            
            if len(self.entropy_buffer) == self.warmup_steps:
                # 计算初始均值和平方均值
                self.ema = np.mean(self.entropy_buffer)
                self.ema_squared = np.mean([x**2 for x in self.entropy_buffer])
            else:
                return None  # 冷启动期不返回阈值
        
        # 更新EMA和EMA²
        self.ema = self.alpha * entropy + (1 - self.alpha) * self.ema
        self.ema_squared = self.alpha * (entropy**2) + (1 - self.alpha) * self.ema_squared
        
        # 计算动态阈值
        variance = self.ema_squared - (self.ema ** 2)
        variance = max(variance, 0)  # 防止负方差
        std = np.sqrt(variance)
        threshold = max(self.ema - self.k * std, 0)
        if self.prev_threshold:
            if pkts_per_sec > 800:
                return self.prev_threshold if threshold < self.prev_threshold else threshold
            else:
                if (self.prev_threshold-threshold)/self.prev_threshold > 0.1:
                    threshold = self.prev_threshold*0.9
                
        self.prev_threshold = threshold
        return threshold
