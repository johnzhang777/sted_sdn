from net.topo import MyTopo
from net.generator import Generator
from config.config import Config
from log.log import LoggerConfig
from detect.evaluation import evaluate
import threading
import logging
import os
import time
import glob


if __name__ == '__main__':

    log_file_pattern = './log/mininet.log*'
    for log_file_path in glob.glob(log_file_pattern):
        if os.path.exists(log_file_path):
            os.remove(log_file_path)
    
    
    # 初始化LoggerConfig类
    LoggerConfig(log_file='./log/mininet.log', level=logging.INFO, mode='w')

    # 获取logger实例
    logger = LoggerConfig.get_logger(__name__)

    topo = MyTopo()
    net = topo.run()
    
    generator = Generator(net)

    time.sleep(5)

    if True:
        # 创建线程
        normal1 = threading.Thread(target=generator.normal)
        normal1.start()

        time.sleep(20)
        attack = threading.Thread(target=generator.attack)
        attack.start()

        # 等待线程完成
        attack.join()
        normal1.join()

        print("After attack")
        normal2 = threading.Thread(target=generator.normal)
        normal2.start()

        normal2.join()
        
    else:
        normal = threading.Thread(target=generator.normal)
        normal.start()
        normal.join()

    # net.stop()
