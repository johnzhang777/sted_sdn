import json


def calculate_packet_length_sums(json_file_path):
    total_length_label_0 = 0
    total_count_label_0 = 0
    total_length_label_1 = 0
    total_count_label_1 = 0

    with open(json_file_path, 'r', encoding='utf-8') as file:
        for line_num, line in enumerate(file, start=1):
            line = line.strip()
            if not line:
                continue

            try:
                record = json.loads(line).get("data_dict")
            except json.JSONDecodeError as error:
                print(f"Warning: line {line_num} is not valid JSON, skipped. Error: {error}")
                continue

            packets_info = record.get("packets_info", [])
            if not isinstance(packets_info, list):
                print(f"Warning: line {line_num} has a non-list 'packets_info', skipped.")
                continue

            for packet in packets_info:
                label = packet.get("label")
                length = packet.get("packet_length")

                if label == 0:
                    total_length_label_0 += int(length)
                    total_count_label_0 += 1
                elif label == 1:
                    total_length_label_1 += int(length)
                    total_count_label_1 += 1

    return total_length_label_0, total_length_label_1, total_count_label_0, total_count_label_1


if __name__ == "__main__":
    file_path = "./experiments/detect_params_20251110_224235.json"
    total_length_label_0, total_length_label_1, total_count_label_0, total_count_label_1 = (
        calculate_packet_length_sums(file_path)
    )
    print(f"label=0 packet_length total: {total_length_label_0}, count: {total_count_label_0}")
    print(f"label=1 packet_length total: {total_length_label_1}, count: {total_count_label_1}")
