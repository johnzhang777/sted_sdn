import math
from collections import Counter
from itertools import combinations


DEFAULT_COLUMNS = [
    'packet_length',
    'ttl',
    'source_ip',
    'destination_ip',
    'protocol',
    'source_port',
    'destination_port',
    'tcp_flags',
]


def _normalize_packet_record(packet_record):
    if not isinstance(packet_record, list):
        return [packet_record]
    return packet_record


def _normalized_entropy_from_counts(counter, total):
    if total == 0 or len(counter) <= 1:
        return 0.0

    probabilities = [count / total for count in counter.values()]
    entropy = -sum(probability * math.log2(probability) for probability in probabilities)
    return entropy / math.log2(len(counter))


def calculate_entropy(packet_info, column_pair):
    try:
        pair_data = []
        for data_item in packet_info:
            normalized_item = _normalize_packet_record(data_item)
            tuple_of_data = tuple(normalized_item[0][column] for column in column_pair)
            pair_data.append(tuple_of_data)

        total = len(pair_data)
        counter = Counter(pair_data)
        return _normalized_entropy_from_counts(counter, total)
    except Exception as error:
        print(f"An error occurred in calculate entropy: {error}")
        return 0.0


def calculate_entropies_for_all_pairs(packet_info, columns=DEFAULT_COLUMNS):
    result = {}
    for column_pair in combinations(columns, 2):
        result[column_pair] = calculate_entropy(packet_info, column_pair)
    return result


def cal_time_entropy(window, time_bin_size):
    """Calculate the normalized entropy of inter-arrival times in one window."""

    if len(window) < 2:
        print("Insufficient data for calculating time entropy.")
        return 0.0

    time_differences = [
        window[index]['timestamp'] - window[index - 1]['timestamp']
        for index in range(1, len(window))
    ]
    binned_diffs = [
        round(time_difference / time_bin_size) * time_bin_size
        for time_difference in time_differences
    ]

    counts = Counter(binned_diffs)
    total = len(binned_diffs)
    return _normalized_entropy_from_counts(counts, total)
