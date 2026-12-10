import json
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import roc_curve

r = {**json.load(open("results/task1.json")), **json.load(open("results/task2.json"))}
history = json.load(open("results/task2_history.json"))
s1, s2 = np.load("results/scores_task1.npz"), np.load("results/scores_task2.npz")
y = s1["y_test"]
scores = {**{k: s1[k] for k in s1.files if k != "y_test"},
          **{k: s2[k] for k in s2.files if k != "y_test"}}

main = ["Gaussian NB", "Gradient Boosting", "AdaBoost", "k-NN (k=5)",
        "SVM (RBF)", "MLP", "LSTM", "CNN (1D)"]
ref = ["Logistic Regression", "Decision Tree"]

# table
print(f"{'model':22s} acc     prec    recall  f1      auc     FP    FN")
for n in main + ref:
    m = r[n]
    print(f"{n:22s} {m['accuracy']:.4f}  {m['precision']:.4f}  {m['recall']:.4f}  "
          f"{m['f1']:.4f}  {m['auc']:.4f}  {m['fp']:5d} {m['fn']:4d}")

# roc curves, second plot is a zoom
fig, ax = plt.subplots(1, 2, figsize=(11, 4.6))
for a, zoom in zip(ax, (False, True)):
    for n in main:
        fpr, tpr, _ = roc_curve(y, scores[n])
        a.plot(fpr, tpr, label=f"{n} (AUC={r[n]['auc']:.4f})")
    a.plot([0, 1], [0, 1], "k--", lw=0.8)
    a.set_xlabel("False positive rate")
    a.set_ylabel("True positive rate")
    a.grid(alpha=0.3)
    if zoom:
        a.set_xlim(0, 0.08)
        a.set_ylim(0.97, 1.002)
        a.set_title("Zoom: top-left corner")
    else:
        a.set_title("ROC curves on the test set")
        a.legend(loc="lower right", fontsize=7.5)
plt.tight_layout()
plt.savefig("results/roc.png", dpi=200)
plt.close()

# bars with the 4 metrics
fig, ax = plt.subplots(figsize=(10, 4))
w = 0.2
x = np.arange(len(main))
for i, metric in enumerate(["accuracy", "precision", "recall", "f1"]):
    ax.bar(x + (i - 1.5) * w, [r[n][metric] for n in main], w, label=metric)
ax.set_xticks(x)
ax.set_xticklabels(main, rotation=20, ha="right")
ax.set_ylim(0.95, 1.002)
ax.set_ylabel("score (axis starts at 0.95)")
ax.grid(axis="y", alpha=0.3)
ax.legend(ncol=4, loc="lower center", bbox_to_anchor=(0.5, 1.0), frameon=False)
plt.tight_layout()
plt.savefig("results/metrics.png", dpi=200)
plt.close()

# confusion matrices
fig, ax = plt.subplots(2, 4, figsize=(12, 5.6))
for a, n in zip(ax.ravel(), main):
    cm = [[r[n]["tn"], r[n]["fp"]], [r[n]["fn"], r[n]["tp"]]]
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", cbar=False, ax=a,
                xticklabels=["BENIGN", "DDoS"], yticklabels=["BENIGN", "DDoS"])
    a.set_title(n, fontsize=9)
    a.set_xlabel("predicted", fontsize=8)
    a.set_ylabel("true", fontsize=8)
plt.tight_layout()
plt.savefig("results/confusion.png", dpi=200)
plt.close()

# training curves of the networks
fig, ax = plt.subplots(1, 2, figsize=(10, 3.6))
for n, c in zip(["MLP", "LSTM", "CNN (1D)"], ["C0", "C1", "C2"]):
    ax[0].plot(history[n]["loss"], color=c, label=f"{n} train")
    ax[0].plot(history[n]["val_loss"], "--", color=c, label=f"{n} val")
    ax[1].plot(history[n]["accuracy"], color=c, label=f"{n} train")
    ax[1].plot(history[n]["val_accuracy"], "--", color=c, label=f"{n} val")
ax[0].set_title("Loss")
ax[0].set_yscale("log")
ax[1].set_title("Accuracy")
ax[1].set_ylim(0.96, 1.0)
ax[1].legend(fontsize=7, ncol=2, loc="lower right")
for a in ax:
    a.set_xlabel("epoch")
    a.grid(alpha=0.3)
plt.tight_layout()
plt.savefig("results/nn_curves.png", dpi=200)
plt.close()
