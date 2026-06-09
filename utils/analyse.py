import re
import statistics
import sys
from datetime import datetime
sys.path.append("./")
from config.config import Config

def parse_log_file(file_path, window_size=800):
    """解析包含timestamp字段的日志文件"""
    timestamps = []
    pattern = r"'timestamp'\s*:\s*(\d+\.\d+)"  # 匹配浮点型时间戳
    
    with open(file_path, 'r') as f:
        for line_num, line in enumerate(f, 1):
            match = re.search(pattern, line)
            if match:
                try:
                    # 转换为浮点数并保留原始精度
                    timestamp = float(match.group(1))
                    timestamps.append(timestamp)
                except ValueError as e:
                    print(f"警告：第{line_num}行时间戳格式错误: {line.strip()}")
    
    # 窗口处理逻辑
    results = []
    total_windows = len(timestamps) // window_size
    for win_idx in range(total_windows):
        start = win_idx * window_size
        end = start + window_size
        window = timestamps[start:end]
        
        # 计算时间间隔（秒）
        intervals = [window[i] - window[i-1] for i in range(1, len(window))]

        window_duration = window[-1] - window[0]
        throughput = len(window) / window_duration if window_duration > 0 else 0
        
        # 统计指标计算
        stats = {
            'window_id': win_idx + 1,
            'packet_count': len(window),
            'start_time': window[0],
            'end_time': window[-1],
            'avg_interval': statistics.fmean(intervals),
            'std_dev': statistics.stdev(intervals) if len(intervals) > 1 else 0,
            'min_interval': min(intervals),
            'max_interval': max(intervals),
            'throughput': throughput
        }
        results.append(stats)
    
    return results

def format_timestamp(ts):
    """将Unix时间戳转换为高精度时间字符串"""
    return datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]

def print_results(results):
    """增强版结果输出"""
    for stat in results:
        print(f"Window {stat['window_id']} [数据包 {stat['packet_count']} 个]:")
        print(f"  ├─ 时间范围: {format_timestamp(stat['start_time'])} → {format_timestamp(stat['end_time'])}")
        print(f"  ├─ 平均间隔: {stat['avg_interval']:.6f}s ± {stat['std_dev']:.4f}s (σ)")
        print(f"  ├─ 最小间隔: {stat['min_interval']:.6f}s")
        print(f"  ├─ 最大间隔: {stat['max_interval']:.6f}s")
        print(f"  └─ 吞吐量: {stat['throughput']:.2f} pkt/s\n" + "─" * 60)

# 使用示例
if __name__ == "__main__":
    path = sys.argv[1]
    config = Config()
    window_size = config.get_window_size()
    analysis_results = parse_log_file(path, window_size)
    print_results(analysis_results)