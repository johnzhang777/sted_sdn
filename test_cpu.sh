#!/bin/bash

SCRIPT="./script.py"
MONITOR_FILE="cpu_monitor_$$.log"
SYS_CPU_LOG="sys_cpu_during_$$.log"

require_commands() {
    for cmd in bc awk python3; do
        if ! command -v "$cmd" &> /dev/null; then
            echo "Error: missing command '$cmd'."
            exit 1
        fi
    done
}

assert_script_exists() {
    if [ ! -f "$SCRIPT" ]; then
        echo "Error: cannot find script $SCRIPT"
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

echo "=== Measure CPU impact of script.py ==="
echo "1. Measuring baseline system CPU..."

measure_baseline_cpu
printf "   Baseline CPU usage: %.2f%%\n\n" "$CPU_BASELINE"

echo "2. Running script.py and monitoring system CPU..."

> "$SYS_CPU_LOG"
> "$MONITOR_FILE"
echo "time,process_cpu_percent" > "$MONITOR_FILE"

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

printf "\n=== Final Result ===\n"
printf "Baseline CPU (idle):      %.2f%%\n" "$CPU_BASELINE"
printf "System CPU during run:    %.2f%%\n" "$CPU_DURING"
printf "Net CPU increase:         %+6.2f%%\n" "$CPU_IMPACT"
printf "(positive means higher system load)\n"
printf "Avg script process CPU:   %.1f%%\n" "$AVG_PROC_CPU"
printf "Script exit code:         %d\n" "$EXIT_CODE"

rm -f "$MONITOR_FILE" "$SYS_CPU_LOG"

echo -e "\nDone."
