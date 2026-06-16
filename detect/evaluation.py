import os

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.metrics import (
    accuracy_score,
    auc,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_curve,
)

NINE_COLUMN_LAYOUT = [
    'entropy',
    'time_entropy',
    'spatiotemporal_entropy',
    'entropy_threshold',
    'attack_ratio',
    'pkts_per_sec',
    'predict',
    'true_label',
    'suspicious',
]
EIGHT_COLUMN_LAYOUT = [
    'entropy',
    'time_entropy',
    'spatiotemporal_entropy',
    'attack_ratio',
    'pkts_per_sec',
    'predict',
    'true_label',
    'suspicious',
]


def combined_entropy_heatmap(entropy_values, replicate_rows=10, title="Spatiotemporal Entropy Heatmap"):
    """Plot the fused spatiotemporal entropy sequence as a heatmap."""

    entropy_array = np.array(entropy_values)
    heatmap_data = np.tile(entropy_array, (replicate_rows, 1))

    plt.figure(figsize=(10, 4), dpi=300)
    sns.heatmap(heatmap_data, cmap='viridis', xticklabels=True, yticklabels=False)
    plt.xlabel("Packets Window", fontsize=20)
    plt.xticks(ticks=range(0, len(entropy_array), 10))
    plt.title(title, fontsize=20)
    plt.tight_layout()
    plt.savefig("./detect/combinedEntropy_heatmap.png")


def _save_heatmap(values, output_path, title, replicate_rows):
    array_values = np.array(values)
    heatmap_data = np.tile(array_values, (replicate_rows, 1))
    plt.figure(figsize=(10, 4), dpi=300)
    sns.heatmap(heatmap_data, cmap='viridis', xticklabels=True, yticklabels=False)
    plt.xlabel("Packets Window", fontsize=20)
    plt.title(title, fontsize=20)
    plt.xticks(ticks=range(0, len(array_values), 10))
    plt.tight_layout()
    plt.savefig(output_path)
    plt.close()


def spatial_and_time_entropy_heatmaps(
    time_entropy,
    spatial_entropy,
    replicate_rows=10,
    title_time="Temporal Entropy Heatmap",
    title_spatial="Spatial Entropy Heatmap",
):
    _save_heatmap(time_entropy, "./detect/timeEntropy_heatmap.png", title_time, replicate_rows)
    _save_heatmap(spatial_entropy, "./detect/spatialEntropy_heatmap.png", title_spatial, replicate_rows)


def load_entropy_data(file_path):
    data = pd.read_csv(file_path, header=None)
    n_cols = data.shape[1]

    if n_cols == 9:
        data.columns = NINE_COLUMN_LAYOUT
    elif n_cols == 8:
        data.columns = EIGHT_COLUMN_LAYOUT
    else:
        raise ValueError(f"鏂囦欢搴旇鏈?鎴?鍒楋紝浣嗗疄闄呮湁{n_cols}鍒?")

    return data


def _calculate_metrics(data):
    y_pred = data['predict'].apply(lambda value: 1 if value >= 0.5 else 0)
    y_true = data['true_label']
    conf_matrix = confusion_matrix(y_true, y_pred)
    false_positive = conf_matrix[0][1]
    true_negative = conf_matrix[0][0]
    false_positive_rate = false_positive / (false_positive + true_negative)

    return {
        'y_true': y_true,
        'data': data,
        'accuracy': accuracy_score(y_true, y_pred),
        'precision': precision_score(y_true, y_pred),
        'recall': recall_score(y_true, y_pred),
        'f1': f1_score(y_true, y_pred),
        'report': classification_report(y_true, y_pred, digits=4),
        'report_dict': classification_report(y_true, y_pred, digits=4, output_dict=True),
        'confusion_matrix': conf_matrix,
        'fpr': false_positive_rate,
    }


def evaluate(file_path='./detect/detection_results.txt'):
    data = load_entropy_data(file_path)
    spatial_entropy_list = data['entropy'].tolist()
    time_entropy_list = data['time_entropy'].tolist()
    spatiotemporal_entropy_list = data['spatiotemporal_entropy'].tolist()
    metrics = _calculate_metrics(data)

    print(
        f"鍑嗙‘鐜? {metrics['accuracy']:.4f} 绮剧‘鐜? {metrics['precision']:.4f} "
        f"鍙洖鐜? {metrics['recall']:.4f} F1鍊? {metrics['f1']:.4f} FPR: {metrics['fpr']:.4f}\n"
    )
    print(metrics['report'])
    print(f"\n娣锋穯鐭╅樀:\n{metrics['confusion_matrix']}")

    report = metrics['report_dict']
    print(
        f"& {metrics['accuracy']:.4f} & {metrics['precision']:.4f} & {metrics['recall']:.4f} "
        f"& {metrics['f1']:.4f} & {metrics['fpr']:.4f} & "
        f"{round(report['0']['support'])}/{round(report['1']['support'])} \\\\ \n"
    )
    print(
        f"{metrics['accuracy']:.4f}\n{metrics['precision']:.4f}\n"
        f"{metrics['recall']:.4f}\n{metrics['f1']:.4f}\n{metrics['fpr']:.4f}\n"
    )

    roc(metrics['y_true'], metrics['data'])
    spatial_and_time_entropy_heatmaps(time_entropy_list, spatial_entropy_list)
    combined_entropy_heatmap(spatiotemporal_entropy_list)


def analyze_detection_time(file_path="./detect/detection_time.txt"):
    try:
        if not os.path.exists(file_path):
            print(f"閿欒: 鏂囦欢涓嶅瓨鍦?- {file_path}")
            return

        df = pd.read_csv(file_path, header=None, names=['delay', 'is_anomaly', 'timestamp'])
        delays_ms = df['delay'] * 1000

        print("=" * 60)
        print("妫€娴嬪欢杩熺粺璁℃姤鍛婏紙鍗曚綅锛氭绉掞級")
        print("=" * 60)
        print(f"鏁版嵁鏂囦欢: {file_path}")
        print(f"鎬昏褰曟暟: {len(df)}")
        print(f"鏁版嵁鏃堕棿鑼冨洿: {df['timestamp'].min()} 鍒?{df['timestamp'].max()}")
        print()

        print("=== 寤惰繜缁熻 (姣) ===")
        print(f"骞冲潎鍊? {delays_ms.mean():.3f} ms")
        print(f"涓綅鏁? {delays_ms.median():.3f} ms")
        print(f"鏈€灏忓€? {delays_ms.min():.3f} ms")
        print(f"鏈€澶у€? {delays_ms.max():.3f} ms")
        print(f"鏍囧噯宸? {delays_ms.std():.3f} ms")
        print(f"95%鍒嗕綅鏁? {delays_ms.quantile(0.95):.3f} ms")
        print(f"99%鍒嗕綅鏁? {delays_ms.quantile(0.99):.3f} ms")
        print()

        anomalies = df['is_anomaly']
        total_anomalies = anomalies.sum()
        anomaly_rate = total_anomalies / len(anomalies) * 100

        print("=== 寮傚父妫€娴嬬粺璁?===")
        print(f"鎬诲紓甯告暟: {int(total_anomalies)}")
        print(f"寮傚父姣斾緥: {anomaly_rate:.2f}%")
        print(f"姝ｅ父妫€娴嬫暟: {len(anomalies) - int(total_anomalies)}")
        print()

        print("=== 寤惰繜鍒嗕綅鏁扮粺璁?(姣) ===")
        for percentile in [0.1, 0.25, 0.5, 0.75, 0.9, 0.95, 0.99]:
            print(f"{int(percentile * 100)}% 鍒嗕綅鏁? {delays_ms.quantile(percentile):.3f} ms")
        print()

        print("=== 寤惰繜鍒嗗竷缁熻 (姣) ===")
        ranges = [
            (0, 1, "0-1 ms"),
            (1, 5, "1-5 ms"),
            (5, 10, "5-10 ms"),
            (10, 50, "10-50 ms"),
            (50, 100, "50-100 ms"),
            (100, float('inf'), ">100 ms"),
        ]

        for min_val, max_val, label in ranges:
            if max_val == float('inf'):
                count = len(delays_ms[delays_ms >= min_val])
            else:
                count = len(delays_ms[(delays_ms >= min_val) & (delays_ms < max_val)])
            percentage = count / len(delays_ms) * 100
            print(f"{label}: {count} 娆?({percentage:.1f}%)")
        print()

    except Exception as error:
        print(f"鍒嗘瀽鏂囦欢鏃跺嚭閿? {error}")


def roc(y_true, data):
    fpr, tpr, thresholds = roc_curve(y_true, data['predict'])
    roc_auc = auc(fpr, tpr)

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
