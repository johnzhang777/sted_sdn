import re
import statistics
import sys
from datetime import datetime

from config.config import Config

TIMESTAMP_PATTERN = r"'timestamp'\s*:\s*(\d+\.\d+)"


def parse_log_file(file_path, window_size=800):
    """Parse timestamp-bearing logs and summarize each fixed-size window."""

    timestamps = []

    with open(file_path, 'r') as file:
        for line_num, line in enumerate(file, 1):
            match = re.search(TIMESTAMP_PATTERN, line)
            if match:
                try:
                    timestamps.append(float(match.group(1)))
                except ValueError:
                    print(f"Warning: invalid timestamp format at line {line_num}: {line.strip()}")

    results = []
    total_windows = len(timestamps) // window_size
    for window_index in range(total_windows):
        start = window_index * window_size
        end = start + window_size
        window = timestamps[start:end]
        intervals = [window[index] - window[index - 1] for index in range(1, len(window))]
        window_duration = window[-1] - window[0]
        throughput = len(window) / window_duration if window_duration > 0 else 0

        results.append(
            {
                'window_id': window_index + 1,
                'packet_count': len(window),
                'start_time': window[0],
                'end_time': window[-1],
                'avg_interval': statistics.fmean(intervals),
                'std_dev': statistics.stdev(intervals) if len(intervals) > 1 else 0,
                'min_interval': min(intervals),
                'max_interval': max(intervals),
                'throughput': throughput,
            }
        )

    return results


def format_timestamp(ts):
    return datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]


def print_results(results):
    for stat in results:
        print(f"Window {stat['window_id']} [{stat['packet_count']} packets]:")
        print(f"  Time range: {format_timestamp(stat['start_time'])} -> {format_timestamp(stat['end_time'])}")
        print(f"  Avg interval: {stat['avg_interval']:.6f}s +/- {stat['std_dev']:.4f}s")
        print(f"  Min interval: {stat['min_interval']:.6f}s")
        print(f"  Max interval: {stat['max_interval']:.6f}s")
        print(f"  Throughput: {stat['throughput']:.2f} pkt/s\n" + "-" * 60)


if __name__ == "__main__":
    path = sys.argv[1]
    config = Config()
    window_size = config.get_window_size()
    analysis_results = parse_log_file(path, window_size)
    print_results(analysis_results)
