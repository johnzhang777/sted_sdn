import glob
import json
import os
import time

from config.config import Config
from detect.detect import Detector
from detect.evaluation import analyze_detection_time, evaluate

EXPERIMENTS_DIR = "./experiments"
RESULT_PATH = [
    "./detect/detection_results.txt",
    "./detect/detection_time.txt",
    "./log/entropy_diff.txt",
]

config = Config()
window_size = config.get_window_size()
warm_up_steps = config.get_threshold('warmup_steps')
beta = config.get_threshold('beta')
detector = Detector(result_path=RESULT_PATH)


def load_detect_params(filename="./detect_params.json"):
    """Load serialized detector inputs produced during online experiments."""

    params_list = []
    try:
        with open(filename, "r") as file:
            for line in file:
                if line.strip():
                    params_list.append(json.loads(line))
        return params_list
    except FileNotFoundError:
        return []


def replay_detect_from_file(filename="./detect_params.json"):
    """Replay detection with previously captured per-window inputs."""

    params_list = load_detect_params(filename)
    for params in params_list:
        detector.detect(
            params['data_dict'],
            params['whether_detect'],
            params['pkts_per_sec'],
        )


def iter_experiment_files(experiments_dir):
    file_pattern = os.path.join(experiments_dir, "*")
    files = [
        (file_path, os.path.getctime(file_path))
        for file_path in glob.glob(file_pattern)
        if os.path.isfile(file_path)
    ]
    files.sort(key=lambda item: item[1])
    return files


if __name__ == '__main__':
    file_to_deletes = [RESULT_PATH[0], RESULT_PATH[1]]
    files = iter_experiment_files(EXPERIMENTS_DIR)

    for index, (file_path, ctime) in enumerate(files, start=1):
        for file_to_delete in file_to_deletes:
            if os.path.exists(file_to_delete):
                os.remove(file_to_delete)

        print(f"Processing file {index}: {file_path} (created at: {ctime})")
        replay_detect_from_file(filename=file_path)
        evaluate(file_path=RESULT_PATH[0])
        analyze_detection_time(file_path=RESULT_PATH[1])
        time.sleep(2)
