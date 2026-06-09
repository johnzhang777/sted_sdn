#!/bin/bash

# kill previous process
PORT=12345
PID=$(lsof -ti :$PORT)

if [ -n "$PID" ]; then
    echo "kill $PID"
    kill -9 $PID
else
    echo "No process found listening on port $PORT."
fi

# 精确匹配 Python 进程，避免误杀
pids=$(ps aux | grep '[p]ython.*handleTCP\.py' | awk '{print $2}')
if [ -z "$pids" ]; then
    echo "No handleTCP.py processes found."
else
    echo "Killing processes: $pids"
    kill $pids
fi

pids=$(ps aux | grep '[p]ython.*main\.py' | awk '{print $2}')
if [ -z "$pids" ]; then
    echo "No main.py processes found."
else
    echo "Killing processes: $pids"
    kill $pids
fi

pids=$(ps aux | grep '[p]ython.*controller\.py' | awk '{print $2}')
if [ -z "$pids" ]; then
    echo "No controller.py processes found."
else
    echo "Killing processes: $pids"
    kill $pids
fi

pids=$(ps aux | grep '[p]ython.*collector\.py' | awk '{print $2}')
if [ -z "$pids" ]; then
    echo "No collector.py processes found."
else
    echo "Killing processes: $pids"
    kill $pids
fi

sleep 1


export PYTHONPATH=$PYTHONPATH:$(pwd)

# 创建实验目录
EXP_DIR="./experiments/"
mkdir -p "$EXP_DIR"

# 设置JSON文件路径
DETECT_PARAMS_FILE="$EXP_DIR/detect_params_$(date +%Y%m%d_%H%M%S).json"
export DETECT_PARAMS_FILE


echo "Clean Mininet environment..."
sudo mn -c

echo "Start Ryu controller..."
ryu-manager net/controller.py &

# wait for Ryu to start
sleep 2

echo "Running main.py..."
python3 main.py