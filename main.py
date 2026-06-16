import glob
import logging
import os
import threading
import time

from log.log import LoggerConfig
from net.generator import Generator
from net.topo import MyTopo

LOG_FILE_PATTERN = './log/mininet.log*'
LOGGER_PATH = './log/mininet.log'
NETWORK_BOOT_WAIT_SECONDS = 5
ATTACK_START_DELAY_SECONDS = 20
RUN_ATTACK_SCENARIO = True


def remove_existing_logs():
    for log_file_path in glob.glob(LOG_FILE_PATTERN):
        if os.path.exists(log_file_path):
            os.remove(log_file_path)


def run_traffic_sequence(generator):
    normal_before_attack = threading.Thread(target=generator.normal)
    normal_before_attack.start()

    time.sleep(ATTACK_START_DELAY_SECONDS)
    attack_thread = threading.Thread(target=generator.attack)
    attack_thread.start()

    attack_thread.join()
    normal_before_attack.join()

    print("After attack")
    normal_after_attack = threading.Thread(target=generator.normal)
    normal_after_attack.start()
    normal_after_attack.join()


def run_normal_only(generator):
    normal_thread = threading.Thread(target=generator.normal)
    normal_thread.start()
    normal_thread.join()


if __name__ == '__main__':
    remove_existing_logs()
    LoggerConfig(log_file=LOGGER_PATH, level=logging.INFO, mode='w')

    topo = MyTopo()
    net = topo.run()
    generator = Generator(net)

    time.sleep(NETWORK_BOOT_WAIT_SECONDS)

    if RUN_ATTACK_SCENARIO:
        run_traffic_sequence(generator)
    else:
        run_normal_only(generator)

    # net.stop()
