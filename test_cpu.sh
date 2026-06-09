#!/bin/bash

SCRIPT="./script.py"
MONITOR_FILE="cpu_monitor_$$.log"
SYS_CPU_LOG="sys_cpu_during_$$.log"

# 检查依赖
for cmd in bc awk python3; do
    if ! command -v "$cmd" &> /dev/null; then
        echo "错误: 缺少命令 '$cmd'，请安装。"
        exit 1
    fi
done

if [ ! -f "$SCRIPT" ]; then
    echo "错误: 找不到脚本 $SCRIPT"
    exit 1
fi

echo "=== 测量 script.py 对系统 CPU 的影响 ==="

# =============== 1. 测量基线（空闲）CPU ===============
echo "1. 测量系统基线 CPU（空闲状态）..."
IDLE_BASELINE=0
for i in {1..3}; do
    idle=$(top -bn1 | grep "Cpu(s)" | awk '{print $8}' | cut -d'%' -f1)
    # 如果 top 输出格式不同（有些系统是 %Cpu(s): ... id,），可改用：
    # idle=$(top -bn2 | grep "Cpu(s)" | tail -n1 | awk '{print $8}' | cut -d'%' -f1)
    IDLE_BASELINE=$(echo "$IDLE_BASELINE + $idle" | bc -l)
    sleep 0.5
done
IDLE_BASELINE=$(echo "scale=2; $IDLE_BASELINE / 3" | bc -l)
CPU_BASELINE=$(echo "100 - $IDLE_BASELINE" | bc -l)
printf "   基线 CPU 使用率: %.2f%%\n\n" "$CPU_BASELINE"

# =============== 2. 启动 script.py 并同时监控系统 CPU ===============
echo "2. 运行 script.py 并监控运行期间的系统 CPU..."

# 清空日志
> "$SYS_CPU_LOG"
> "$MONITOR_FILE"
echo "时间,进程CPU%" > "$MONITOR_FILE"

# 启动目标脚本
python3 "$SCRIPT" &
PY_PID=$!

# --- 监控系统 CPU（在 script.py 运行期间持续采样）---
(
    while kill -0 "$PY_PID" 2>/dev/null; do
        # 获取当前 idle%
        idle=$(top -bn1 | grep "Cpu(s)" | awk '{print $8}' | cut -d'%' -f1)
        if [[ -n "$idle" && "$idle" =~ ^[0-9]*\.?[0-9]+$ ]]; then
            cpu=$(echo "100 - $idle" | bc -l)
            echo "$cpu" >> "$SYS_CPU_LOG"
        fi
        sleep 0.5
    done
) &
SYS_MONITOR_PID=$!

# --- 同时监控进程 CPU（可选，用于对比）---
monitor_pid() {
    local pid=$1
    local file=$2
    while kill -0 "$pid" 2>/dev/null; do
        cpu_val=$(ps -p "$pid" -o %cpu= 2>/dev/null | awk '{c=$1+0; if(c>100) c=100; if(c<0) c=0; print c}')
        echo "$(date +%H:%M:%S),$cpu_val" >> "$file"
        sleep 0.5
    done
}
monitor_pid "$PY_PID" "$MONITOR_FILE" &
PROC_MONITOR_PID=$!

# 等待主进程结束
wait "$PY_PID"
EXIT_CODE=$?

# 停止监控
kill "$SYS_MONITOR_PID" "$PROC_MONITOR_PID" 2>/dev/null
wait "$SYS_MONITOR_PID" "$PROC_MONITOR_PID" 2>/dev/null

# =============== 3. 计算运行期间平均系统 CPU ===============
if [ -s "$SYS_CPU_LOG" ]; then
    CPU_DURING=$(awk '{sum+=$1; count++} END {if(count>0) printf "%.2f", sum/count}' "$SYS_CPU_LOG")
else
    CPU_DURING=$CPU_BASELINE
fi

# =============== 4. 分析进程 CPU（可选）==============
AVG_PROC_CPU=0
if [ -f "$MONITOR_FILE" ] && [ $(wc -l < "$MONITOR_FILE") -gt 1 ]; then
    AVG_PROC_CPU=$(awk -F, 'NR>1 {sum+=$2; count++} END {if(count>0) printf "%.1f", sum/count}' "$MONITOR_FILE")
fi

# =============== 5. 输出结果 ===============
CPU_IMPACT=$(echo "$CPU_DURING - $CPU_BASELINE" | bc -l)

printf "\n=== 最终结果 ===\n"
printf "基线 CPU（空闲）:     %.2f%%\n" "$CPU_BASELINE"
printf "运行期间系统 CPU:     %.2f%%\n" "$CPU_DURING"
printf "系统 CPU 净增量:      %+6.2f%%\n" "$CPU_IMPACT"
printf "（正值 = 系统负载上升）\n"
printf "脚本进程平均 CPU:     %.1f%%\n" "$AVG_PROC_CPU"
printf "脚本退出码:           %d\n" "$EXIT_CODE"

# =============== 6. 清理 ===============
rm -f "$MONITOR_FILE" "$SYS_CPU_LOG"

echo -e "\n✅ 完成。"