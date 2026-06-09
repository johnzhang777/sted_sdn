from detect.detect import Detector
from detect.evaluation import evaluate
from detect.evaluation import analyze_detection_time
from config.config import Config
import json
import pandas as pd
import time
import os
import glob
# import sys

# print(os.getcwd())
# sys.path.append('/')
# print(os.getcwd())



config = Config()
window_size = config.get_window_size()
warm_up_steps = config.get_threshold('warmup_steps')
beta = config.get_threshold('beta')
result_path=[f"./detect/detection_results.txt", f"./detect/detection_time.txt", f"./log/entropy_diff.txt"]
detector = Detector(result_path=result_path)


# def construct(window_data):
#     data_dict = {
#         'switch' : 's2',
#         'packets_info' : window_data
#     }
#     return data_dict

# def get_parameters():
#     suspicious = []
#     for i in range(warm_up_steps+3):
#         suspicious.append(False)
#     file_path = './detect/detection_results.txt'
#     data = pd.read_csv(file_path, header=None, names=['entropy', 'time_entropy', 'spatiotemporal_entropy', 'entropy_threshold', 'attack_ratio', 'pkts_per_sec', 'predict', 'true_label', 'suspicious'])

#     suspicious_list = [item.lower() == ' true' for item in data['suspicious'].tolist()]
#     suspicious = suspicious + suspicious_list

#     pkts_per_sec = []
#     for i in range(warm_up_steps+3):
#         pkts_per_sec.append(0)
#     pkts_per_sec_list = data['pkts_per_sec'].tolist()
#     pkts_per_sec = pkts_per_sec + pkts_per_sec_list

#     return suspicious, pkts_per_sec

# def parse_log_file(file_path, window_size):

#     suspicious, pkts_per_sec = get_parameters()

#     index = 0

#     # 打开 .log 文件
#     with open(file_path, 'r') as file:
#         window_data = []  # 用于存储当前窗口的数据
#         # 逐行读取文件
#         start_time = time.time()
#         for line in file:
#             # 去除行末的换行符
#             line = line.strip()
#             line = line.replace("'", '"')
#             line = line.replace("None", "null")
#             # 将字符串化的字典解析为 Python 字典
#             try:
#                 data = json.loads(line)
#                 window_data.append(data)  # 将解析后的字典添加到窗口数据中
#                 # 如果窗口数据达到 window_size，进行 a 操作
#                 if len(window_data) == window_size:
#                     # 调用 a 操作，例如处理 window_data
#                     data_dict = construct(window_data)
#                     detector.detect(data_dict, suspicious[index], pkts_per_sec[index])
#                     index += 1
#                     window_data = []  # 清空窗口数据
#             except json.JSONDecodeError as e:
#                 print(f"解析错误: {e}，当前行内容: {line}")

#         # 处理剩余的不足一个窗口的数据
#         if window_data:
#             end_time = time.time()
#             print(f"耗时：{end_time - start_time}")
#             print("剩余数据不足一个窗口大小，直接返回:")

def load_detect_params(filename="./detect_params.json"):
    """从文件加载detect参数"""
    params_list = []
    try:
        with open(filename, "r") as f:
            for line in f:
                if line.strip():
                    params_list.append(json.loads(line))
        return params_list
    except FileNotFoundError:
        return []

def replay_detect_from_file(filename="./detect_params.json"):
    """使用保存的参数重新运行detect实验"""
    params_list = load_detect_params(filename)
    
    for params in params_list:
        # print(f"重放实验 - 时间: {params['timestamp']}, 线程ID: {params['thread_id']}")
        
        # 使用保存的参数调用detect方法
        result = detector.detect(
            params['data_dict'],
            params['whether_detect'],
            params['pkts_per_sec'],
        )

if __name__ == '__main__':
    # 遍历 /experiments/ 文件夹下的所有文件
    experiments_dir = "./experiments"
    file_pattern = os.path.join(experiments_dir, "*")

    file_to_deletes = [result_path[0], result_path[1]]

    # 按创建时间排序
    files = [(file_path, os.path.getctime(file_path)) for file_path in glob.glob(file_pattern) if os.path.isfile(file_path)]
    files.sort(key=lambda x: x[1])  # 按时间戳排序

    i = 0
    for file_path, ctime in files:
        i+=1
        for file_to_delete in file_to_deletes:
            if os.path.exists(file_to_delete):
                # 删除文件
                os.remove(file_to_delete)

        print(f"处理文件{i}: {file_path} (创建时间: {ctime})")     
        replay_detect_from_file(filename=file_path)
        evaluate(file_path=result_path[0])
        analyze_detection_time(file_path=result_path[1])
        time.sleep(2)
