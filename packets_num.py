import json

def calculate_packet_length_sums(json_file_path):
    total_length_label_0 = 0
    total_count_label_0 = 0
    total_length_label_1 = 0
    total_count_label_1 = 0

    with open(json_file_path, 'r', encoding='utf-8') as f:
        for line_num, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue  # 跳过空行
            try:
                record = json.loads(line).get("data_dict")
            except json.JSONDecodeError as e:
                print(f"警告：第 {line_num} 行不是有效的 JSON，跳过。错误: {e}")
                continue

            packets_info = record.get("packets_info", [])
            if not isinstance(packets_info, list):
                print(f"警告：第 {line_num} 行的 'packets_info' 不是列表，跳过。")
                continue

            for packet in packets_info:
                label = packet.get("label")
                length = packet.get("packet_length")

                # # 确保 label 是 0 或 1，且 length 是数字
                # if label not in (0, 1):
                #     continue  # 跳过无效 label
                # if not isinstance(length, (int, float)):
                #     continue  # 跳过无效 packet_length

                if label == 0:
                    total_length_label_0 += int(length)
                    total_count_label_0 += 1
                elif label == 1:
                    total_length_label_1 += int(length)
                    total_count_label_1 += 1

    return total_length_label_0, total_length_label_1, total_count_label_0, total_count_label_1

# 使用示例
if __name__ == "__main__":
    file_path = "./experiments/detect_params_20251110_224235.json"  # 替换为你的文件路径
    total_length_label_0, total_length_label_1, total_count_label_0, total_count_label_1 = calculate_packet_length_sums(file_path)
    print(f"label=0 的 packet_length 总和: {total_length_label_0}, 数量为{total_count_label_0}")
    print(f"label=1 的 packet_length 总和: {total_length_label_1}, 数量为{total_count_label_1}")