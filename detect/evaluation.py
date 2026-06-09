import pandas as pd
import numpy as np
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, classification_report, confusion_matrix
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import roc_curve, auc
import os

def combined_entropy_heatmap(entropy_values, replicate_rows=10, title="Spatiotemporal Entropy Heatmap"):
    """
    绘制时空熵热力图，输入为线性组合后的单一时空熵序列。
    
    :param entropy_values: 1D列表或数组，每个元素为一个时间窗口的时空熵值
    :param replicate_rows: 复制的行数，用于生成二维矩阵（默认10行）
    :param title: 图形标题
    """
    # 将1D数据复制为二维数据，方便绘制热力图
    entropy_array = np.array(entropy_values)
    heatmap_data = np.tile(entropy_array, (replicate_rows, 1))
    
    plt.figure(figsize=(10, 4), dpi=300)
    ax = sns.heatmap(heatmap_data, cmap='viridis',
                      xticklabels=True, yticklabels=False)
    plt.xlabel("Packets Window", fontsize=20)
    plt.xticks(ticks=range(0, len(entropy_array), 10))
    plt.title(title, fontsize=20)
    plt.tight_layout()
    plt.savefig("./detect/combinedEntropy_heatmap.png")


def spatial_and_time_entropy_heatmaps(time_entropy, spatial_entropy, replicate_rows=10, 
                                             title_time="Temporal Entropy Heatmap", 
                                             title_spatial="Spatial Entropy Heatmap"):
    """
    分别绘制时间熵和空间熵的热力图，输入为两个1D熵值序列。
    
    :param time_entropy: 1D列表或数组，表示每个时间窗口的时间熵值
    :param spatial_entropy: 1D列表或数组，表示每个时间窗口的空间熵值
    :param replicate_rows: 复制的行数，用于生成二维矩阵（默认10行）
    :param title_time: 时间熵热力图的标题
    :param title_spatial: 空间熵热力图的标题
    """
    time_entropy_array = np.array(time_entropy)
    spatial_entropy_array = np.array(spatial_entropy)

    # 复制数据构成二维矩阵
    heatmap_data_time = np.tile(time_entropy_array, (replicate_rows, 1))
    heatmap_data_spatial = np.tile(spatial_entropy_array, (replicate_rows, 1))

    # 创建第一个图
    plt.figure(figsize=(10, 4), dpi=300)  # 减小fig的高度
    sns.heatmap(heatmap_data_time, cmap='viridis', xticklabels=True, yticklabels=False)
    plt.xlabel("Packets Window", fontsize=20)  # 增大xlabel的字号
    plt.title(title_time, fontsize=20)
    plt.xticks(ticks=range(0, len(time_entropy_array), 10))
    plt.tight_layout()
    plt.savefig("./detect/timeEntropy_heatmap.png")
    plt.close()

    # 创建第二个图
    plt.figure(figsize=(10, 4), dpi=300)  # 减小fig的高度
    sns.heatmap(heatmap_data_spatial, cmap='viridis', xticklabels=True, yticklabels=False)
    plt.xlabel("Packets Window", fontsize=20)  # 增大xlabel的字号
    plt.title(title_spatial, fontsize=20)
    plt.xticks(ticks=range(0, len(spatial_entropy_array), 10))
    plt.tight_layout()
    plt.savefig("./detect/spatialEntropy_heatmap.png")
    plt.close()

def load_entropy_data(file_path):
    # 读取数据
    data = pd.read_csv(file_path, header=None)
    
    n_cols = data.shape[1]
    
    if n_cols == 9:
        columns = ['entropy', 'time_entropy', 'spatiotemporal_entropy', 'entropy_threshold',
                  'attack_ratio', 'pkts_per_sec', 'predict', 'true_label', 'suspicious']
    elif n_cols == 8:
        columns = ['entropy', 'time_entropy', 'spatiotemporal_entropy',
                  'attack_ratio', 'pkts_per_sec', 'predict', 'true_label', 'suspicious']
    else:
        raise ValueError(f"文件应该有8或9列，但实际有{n_cols}列")
    
    data.columns = columns
    return data

def evaluate(file_path='./detect/detection_results.txt'):

    # 读取文件
    data = load_entropy_data(file_path)

    spatial_entropy_list = data['entropy'].tolist()
    time_entropy_list = data['time_entropy'].tolist()
    spatiotemporal_entropy_list = data['spatiotemporal_entropy'].tolist()

    # 提取预测值和真实标签
    y_pred = data['predict'].apply(lambda x: 1 if x >= 0.5 else 0)
    y_true = data['true_label']

    accuracy = accuracy_score(y_true, y_pred)
    precision = precision_score(y_true, y_pred)
    recall = recall_score(y_true, y_pred)
    f1 = f1_score(y_true, y_pred)

    # 生成分类报告
    report = classification_report(y_true, y_pred, digits=4)

    # 生成混淆矩阵
    conf_matrix = confusion_matrix(y_true, y_pred)

    # 计算假阳性率
    FP = conf_matrix[0][1]
    TN = conf_matrix[0][0]
    FPR = FP / (FP + TN)

    # 输出结果
    print(f"准确率: {accuracy:.4f} 精确率: {precision:.4f} 召回率: {recall:.4f} F1值: {f1:.4f} FPR: {FPR:.4f}\n")
    print(report)
    print(f"\n混淆矩阵:\n{conf_matrix}")

    report = classification_report(y_true, y_pred, digits=4, output_dict=True)
    print(f"& {accuracy:.4f} & {precision:.4f} & {recall:.4f} & {f1:.4f} & {FPR:.4f} & {round(report['0']['support'])}/{round(report['1']['support'])} \\\\ \n")
    print(f"{accuracy:.4f}\n{precision:.4f}\n{recall:.4f}\n{f1:.4f}\n{FPR:.4f}\n")
    # logger.info(f"& {accuracy:.4f} & {precision:.4f} & {recall:.4f} & {f1:.4f} & {round(report['0']['support'])}/{round(report['1']['support'])} \\\\")

    roc(y_true, data)
    spatial_and_time_entropy_heatmaps(time_entropy_list, spatial_entropy_list)
    combined_entropy_heatmap(spatiotemporal_entropy_list)


def analyze_detection_time(file_path="./detect/detection_time.txt"):
    """
    分析检测时间文件，输出统计信息（单位：毫秒）
    """
    try:
        # 检查文件是否存在
        if not os.path.exists(file_path):
            print(f"错误: 文件不存在 - {file_path}")
            return
        
        # 读取文件
        # 根据你的格式：delay, is_anomaly, timestamp
        df = pd.read_csv(file_path, header=None, 
                        names=['delay', 'is_anomaly', 'timestamp'])
        
        # 将延迟从秒转换为毫秒
        delays_ms = df['delay'] * 1000  # 秒转毫秒
        
        print("=" * 60)
        print("检测延迟统计报告（单位：毫秒）")
        print("=" * 60)
        print(f"数据文件: {file_path}")
        print(f"总记录数: {len(df)}")
        print(f"数据时间范围: {df['timestamp'].min()} 到 {df['timestamp'].max()}")
        print()
        
        # 基本统计（毫秒）
        print("=== 延迟统计 (毫秒) ===")
        print(f"平均值: {delays_ms.mean():.3f} ms")
        print(f"中位数: {delays_ms.median():.3f} ms")
        print(f"最小值: {delays_ms.min():.3f} ms")
        print(f"最大值: {delays_ms.max():.3f} ms")
        print(f"标准差: {delays_ms.std():.3f} ms")
        print(f"95%分位数: {delays_ms.quantile(0.95):.3f} ms")
        print(f"99%分位数: {delays_ms.quantile(0.99):.3f} ms")
        print()
        
        # 异常检测统计
        anomalies = df['is_anomaly']
        total_anomalies = anomalies.sum()
        anomaly_rate = total_anomalies / len(anomalies) * 100
        
        print("=== 异常检测统计 ===")
        print(f"总异常数: {int(total_anomalies)}")
        print(f"异常比例: {anomaly_rate:.2f}%")
        print(f"正常检测数: {len(anomalies) - int(total_anomalies)}")
        print()
        
        # 分位数统计（毫秒）
        print("=== 延迟分位数统计 (毫秒) ===")
        percentiles = [0.1, 0.25, 0.5, 0.75, 0.9, 0.95, 0.99]
        for p in percentiles:
            print(f"{int(p*100)}% 分位数: {delays_ms.quantile(p):.3f} ms")
        print()
        
        # 延迟分布统计
        print("=== 延迟分布统计 (毫秒) ===")
        ranges = [
            (0, 1, "0-1 ms"),
            (1, 5, "1-5 ms"), 
            (5, 10, "5-10 ms"),
            (10, 50, "10-50 ms"),
            (50, 100, "50-100 ms"),
            (100, float('inf'), ">100 ms")
        ]
        
        for min_val, max_val, label in ranges:
            if max_val == float('inf'):
                count = len(delays_ms[delays_ms >= min_val])
            else:
                count = len(delays_ms[(delays_ms >= min_val) & (delays_ms < max_val)])
            percentage = count / len(delays_ms) * 100
            print(f"{label}: {count} 次 ({percentage:.1f}%)")
        print()
        
    except Exception as e:
        print(f"分析文件时出错: {e}")

def roc(y_true, data):
    # 计算ROC曲线的TPR、FPR和阈值
    fpr, tpr, thresholds = roc_curve(y_true, data['predict'])

    # 计算AUC值
    roc_auc = auc(fpr, tpr)

    # 绘制ROC曲线
    plt.figure(figsize=(8, 6))
    plt.plot(fpr, tpr, color='darkorange', lw=2, label=f'ROC curve (AUC = {roc_auc:.2f})')
    plt.plot([0, 1], [0, 1], color='navy', lw=2, linestyle='--', label='Random Guess')
    plt.xlabel('False Positive Rate (FPR)')
    plt.ylabel('True Positive Rate (TPR)')
    plt.title('Receiver Operating Characteristic (ROC) Curve')
    plt.legend(loc="lower right")
    plt.savefig("./detect/roc_curve.png")
    

if __name__ == "__main__":
    evaluate()
    analyze_detection_time()