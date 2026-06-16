#!/bin/bash

PORT=12345
EXP_DIR="./experiments/"

kill_port_process() {
    local pid
    pid=$(lsof -ti :"$PORT")

    if [ -n "$pid" ]; then
        echo "kill $pid"
        kill -9 "$pid"
    else
        echo "No process found listening on port $PORT."
    fi
}

kill_python_processes() {
    local pattern="$1"
    local pids
    pids=$(ps aux | grep "[p]ython.*${pattern}" | awk '{print $2}')
    if [ -z "$pids" ]; then
        echo "No ${pattern} processes found."
    else
        echo "Killing processes: $pids"
        kill $pids
    fi
}

kill_port_process
kill_python_processes "handleTCP\.py"
kill_python_processes "main\.py"
kill_python_processes "controller\.py"
kill_python_processes "collector\.py"

sleep 1

export PYTHONPATH="$PYTHONPATH:$(pwd)"
mkdir -p "$EXP_DIR"

DETECT_PARAMS_FILE="$EXP_DIR/detect_params_$(date +%Y%m%d_%H%M%S).json"
export DETECT_PARAMS_FILE

echo "Clean Mininet environment..."
sudo mn -c

echo "Start Ryu controller..."
ryu-manager net/controller.py &

sleep 2

echo "Running main.py..."
python3 main.py
