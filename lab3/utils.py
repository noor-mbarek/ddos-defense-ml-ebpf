import json
import numpy as np
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                             f1_score, roc_auc_score, confusion_matrix)

SEED = 42


def load_data(path="data/preprocessed_data.npz"):
    d = np.load(path, allow_pickle=True)
    return d["X_train"], d["X_test"], d["y_train"], d["y_test"]


def evaluate(y_true, score, pred, fit_time, pred_time):
    tn, fp, fn, tp = confusion_matrix(y_true, pred).ravel()
    return {
        "accuracy": accuracy_score(y_true, pred),
        "precision": precision_score(y_true, pred),
        "recall": recall_score(y_true, pred),
        "f1": f1_score(y_true, pred),
        "auc": roc_auc_score(y_true, score),
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
        "fit_s": round(fit_time, 1), "predict_s": round(pred_time, 1),
    }


def save_json(obj, path):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2)
