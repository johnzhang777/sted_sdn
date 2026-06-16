#!/bin/bash

SCRIPT="./script.py"
MONITOR_FILE="cpu_monitor_$$.log"
SYS_CPU_LOG="sys_cpu_during_$$.log"

require_commands() {
    for cmd in bc awk python3; do
        if ! command -v "$cmd" &> /dev/null; then
            echo "閿欒: 缂哄皯鍛戒护 '$cmd'锛岃瀹夎銆?"
            exit 1
        fi
    done
}

assert_script_exists() {
    if [ ! -f "$SCRIPT" ]; then
        echo "閿欒: 鎵句笉鍒拌剼鏈?$SCRIPT"
        exit 1
    fi
}

measure_baseline_cpu() {
    local idle_baseline=0
    for _ in {1..3}; do
        local idle
        idle=$(top -bn1 | grep "Cpu(s)" | awk '{print $8}' | cut -d'%' -f1)
        idle_baseline=$(echo "$idle_baseline + $idle" | bc -l)
        sleep 0.5
    done
    idle_baseline=$(echo "scale=2; $idle_baseline / 3" | bc -l)
    CPU_BASELINE=$(echo "100 - $idle_baseline" | bc -l)
}

monitor_pid() {
    local pid=$1
    local file=$2
    while kill -0 "$pid" 2>/dev/null; do
        cpu_val=$(ps -p "$pid" -o %cpu= 2>/dev/null | awk '{c=$1+0; if(c>100) c=100; if(c<0) c=0; print c}')
        echo "$(date +%H:%M:%S),$cpu_val" >> "$file"
        sleep 0.5
    done
}

require_commands
assert_script_exists

echo "=== 娴嬮噺 script.py 瀵圭郴缁?CPU 鐨勫奖鍝?==="
echo "1. 娴嬮噺绯荤粺鍩虹嚎 CPU锛堢┖闂茬姸鎬侊級..."

measure_baseline_cpu
printf "   鍩虹嚎 CPU 浣跨敤鐜? %.2f%%\n\n" "$CPU_BASELINE"

echo "2. 杩愯 script.py 骞剁洃鎺ц繍琛屾湡闂寸殑绯荤粺 CPU..."

> "$SYS_CPU_LOG"
> "$MONITOR_FILE"
echo "鏃堕棿,杩涚▼CPU%" > "$MONITOR_FILE"

python3 "$SCRIPT" &
PY_PID=$!

(
    while kill -0 "$PY_PID" 2>/dev/null; do
        idle=$(top -bn1 | grep "Cpu(s)" | awk '{print $8}' | cut -d'%' -f1)
        if [[ -n "$idle" && "$idle" =~ ^[0-9]*\.?[0-9]+$ ]]; then
            cpu=$(echo "100 - $idle" | bc -l)
            echo "$cpu" >> "$SYS_CPU_LOG"
        fi
        sleep 0.5
    done
) &
SYS_MONITOR_PID=$!

monitor_pid "$PY_PID" "$MONITOR_FILE" &
PROC_MONITOR_PID=$!

wait "$PY_PID"
EXIT_CODE=$?

kill "$SYS_MONITOR_PID" "$PROC_MONITOR_PID" 2>/dev/null
wait "$SYS_MONITOR_PID" "$PROC_MONITOR_PID" 2>/dev/null

if [ -s "$SYS_CPU_LOG" ]; then
    CPU_DURING=$(awk '{sum+=$1; count++} END {if(count>0) printf "%.2f", sum/count}' "$SYS_CPU_LOG")
else
    CPU_DURING=$CPU_BASELINE
fi

AVG_PROC_CPU=0
if [ -f "$MONITOR_FILE" ] && [ "$(wc -l < "$MONITOR_FILE")" -gt 1 ]; then
    AVG_PROC_CPU=$(awk -F, 'NR>1 {sum+=$2; count++} END {if(count>0) printf "%.1f", sum/count}' "$MONITOR_FILE")
fi

CPU_IMPACT=$(echo "$CPU_DURING - $CPU_BASELINE" | bc -l)

printf "\n=== 鏈€缁堢粨鏋?===\n"
printf "鍩虹嚎 CPU锛堢┖闂诧級:     %.2f%%\n" "$CPU_BASELINE"
printf "杩愯鏈熼棿绯荤粺 CPU:     %.2f%%\n" "$CPU_DURING"
printf "绯荤粺 CPU 鍑€澧為噺:      %+6.2f%%\n" "$CPU_IMPACT"
printf "锛堟鍊?= 绯荤粺璐熻浇涓婂崌锛塡n"
printf "鑴氭湰杩涚▼骞冲潎 CPU:     %.1f%%\n" "$AVG_PROC_CPU"
printf "鑴氭湰閫€鍑虹爜:           %d\n" "$EXIT_CODE"

rm -f "$MONITOR_FILE" "$SYS_CPU_LOG"

echo -e "\n鉁?瀹屾垚銆?"
