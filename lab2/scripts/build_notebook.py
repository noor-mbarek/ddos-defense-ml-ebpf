#!/usr/bin/env python3
import nbformat as nbf

nb = nbf.v4.new_notebook()
cells = []
def md(t): cells.append(nbf.v4.new_markdown_cell(t))
def code(t): cells.append(nbf.v4.new_code_cell(t))

md("""# Lab 2 — ML for DDoS Detection
Task 3 (pre-processing) and Task 4 (classification) on the CIC-IDS-2017
`Friday-WorkingHours-Afternoon-DDoS` dataset. Each step is one cell.""")

md("""## Setup""")
code("""import numpy as np, pandas as pd, joblib, json, os
import matplotlib.pyplot as plt, seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import MinMaxScaler
from sklearn.feature_selection import SelectKBest, f_classif
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import (classification_report, confusion_matrix,
                             accuracy_score, precision_score, recall_score, f1_score)

os.makedirs("figures", exist_ok=True)
os.makedirs("models", exist_ok=True)
CSV = "../dataset/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
RANDOM_STATE = 42""")

md("""# Task 3 — Data Pre-processing

## Step 1 — Load the data and look at the labels
The column names in this dataset have **leading spaces** (e.g. `" Label"`), so the
first thing we do after loading is strip them, otherwise every later column
reference fails. Then we check the two classes.""")
code("""df = pd.read_csv(CSV, low_memory=False)
df.columns = df.columns.str.strip()          # remove the leading-space trap
print("dataset shape:", df.shape)
print(df["Label"].value_counts())""")

code("""# label distribution figure
ax = df["Label"].value_counts().plot(kind="bar", color=["#41729F", "#B53A2E"])
ax.set_title("Label distribution"); ax.set_ylabel("number of flows")
plt.xticks(rotation=0); plt.tight_layout()
plt.savefig("figures/label_distribution.png", dpi=150); plt.show()""")

md("""## Step 2 — Encode the label and separate features
Machine-learning models need numbers, so `BENIGN -> 0` and `DDoS -> 1`.
`X` holds the numeric features, `y` holds the label.""")
code("""df["Label"] = df["Label"].map({"BENIGN": 0, "DDoS": 1})
X = df.drop(columns=["Label"]).select_dtypes("number")
y = df["Label"]
print("feature columns:", X.shape[1])""")

md("""## Step 3 — Manage Infinity and NaN values
A few throughput columns (`Flow Bytes/s`, `Flow Packets/s`) contain infinity or
missing values. We turn every infinity into NaN so missing data is one single
kind, then drop those rows. It is a tiny fraction of the data, so dropping is
cleaner than guessing replacement values.""")
code("""X = X.replace([np.inf, -np.inf], np.nan)
before = len(X)
mask = X.notna().all(axis=1)
X, y = X[mask], y[mask]
dropped = before - len(X)
print(f"dropped {dropped} rows ({100*dropped/before:.3f}% of the data), {len(X)} remain")

# verify it worked
assert X.isna().sum().sum() == 0
assert np.isinf(X.to_numpy()).sum() == 0
print("no NaN, no infinity remaining  OK")""")

md("""## Step 3b — Drop constant columns
Some features have the same value in every row (zero variance). They carry no
information and make the feature ranking complain, so we remove them.""")
code("""nunique = X.nunique()
constant_cols = nunique[nunique <= 1].index.tolist()
X = X.drop(columns=constant_cols)
print(f"dropped {len(constant_cols)} constant columns, {X.shape[1]} features left")""")

md("""## Step 4 — Split into train and test *before* scaling
This split comes **before** scaling and feature selection on purpose: the scaler
and the selector must learn only from the training data. If they saw the test
rows, information would leak and the accuracy in Task 4 would be falsely high.
`stratify=y` keeps the same class balance in both halves.""")
code("""X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, stratify=y, random_state=RANDOM_STATE)
print(f"train={len(X_train)}  test={len(X_test)}")
print(f"DDoS share  train={y_train.mean():.3f}  test={y_test.mean():.3f}  (should match)")""")

md("""## Step 5 — Min-max scaling
`MinMaxScaler` squeezes every feature into the range [0, 1] so that a feature
with large values does not dominate the ones with small values. We **fit on the
training set only**, then apply the same scaling to both sets.""")
code("""scaler = MinMaxScaler().fit(X_train)
X_train_scaled = scaler.transform(X_train)
X_test_scaled = scaler.transform(X_test)
print(f"scaled training range: [{X_train_scaled.min():.2f}, {X_train_scaled.max():.2f}]")
assert X_train_scaled.min() >= 0 and X_train_scaled.max() <= 1.0001
print("scaling in [0,1]  OK")""")

md("""## Step 6 — Select the 20 best features
`SelectKBest` with the ANOVA F-test (`f_classif`) scores every feature by how well
it separates BENIGN from DDoS, and keeps the 20 highest. We fit on the training
set only, then reduce both sets to those 20 columns.""")
code("""selector = SelectKBest(f_classif, k=20).fit(X_train_scaled, y_train)
selected = X.columns[selector.get_support()].tolist()
scores = selector.scores_[selector.get_support()]

ranking = pd.DataFrame({"feature": selected, "F_score": scores}
                       ).sort_values("F_score", ascending=False).reset_index(drop=True)
print(ranking.to_string())
assert len(selected) == 20""")

code("""# top-20 feature figure
plt.figure(figsize=(8, 6))
sns.barplot(data=ranking, y="feature", x="F_score", color="#41729F")
plt.title("Top 20 features by ANOVA F-score"); plt.tight_layout()
plt.savefig("figures/top20_features.png", dpi=150); plt.show()""")

md("""## Step 7 — Reduce the data and save everything
Transform both sets down to the 20 features and save the scaler, the selector and
the feature list so Task 4 and the real-time demo reuse exactly the same steps.""")
code("""X_train_20 = selector.transform(X_train_scaled)
X_test_20 = selector.transform(X_test_scaled)

# fitted transforms, feature list and (below) the model
joblib.dump(scaler, "models/scaler.joblib")
joblib.dump(selector, "models/selector.joblib")
json.dump(selected, open("models/features.json", "w"), indent=2)

# the preprocessed dataset itself: exact scaled 20-feature train/test split
np.savez_compressed("models/preprocessed_data.npz",
                    X_train=X_train_20, X_test=X_test_20,
                    y_train=y_train.values, y_test=y_test.values,
                    features=np.array(selected))
# human-readable CSVs (20 features + label), ready for Lab 3
pd.DataFrame(X_train_20, columns=selected).assign(Label=y_train.values)\\
  .to_csv("preprocessed_train.csv", index=False)
pd.DataFrame(X_test_20, columns=selected).assign(Label=y_test.values)\\
  .to_csv("preprocessed_test.csv", index=False)

print("saved scaler, selector, features.json")
print("saved preprocessed_data.npz + preprocessed_train.csv + preprocessed_test.csv")
print("final shapes:", X_train_20.shape, X_test_20.shape)""")

md("""# Task 4 — Machine-learning classifiers
Train Logistic Regression and a Decision Tree on the 20 features, then compare.""")

md("""## Step 8 — Train both classifiers""")
code("""logreg = LogisticRegression(max_iter=1000).fit(X_train_20, y_train)
dtree = DecisionTreeClassifier(random_state=RANDOM_STATE).fit(X_train_20, y_train)
print("both models trained")""")

md("""## Step 9 — Evaluate on the test set""")
code("""rows = []
for name, model in [("Logistic Regression", logreg), ("Decision Tree", dtree)]:
    pred = model.predict(X_test_20)
    rows.append({
        "model": name,
        "accuracy":  accuracy_score(y_test, pred),
        "precision": precision_score(y_test, pred),
        "recall":    recall_score(y_test, pred),
        "f1":        f1_score(y_test, pred),
    })
    print(f"\\n=== {name} ===")
    print(classification_report(y_test, pred, target_names=["BENIGN", "DDoS"]))

metrics = pd.DataFrame(rows).set_index("model").round(4)
print(metrics.to_string())
assert (metrics["accuracy"] > 0.95).all()""")

md("""## Step 10 — Confusion matrices""")
code("""for name, model, fname in [("Logistic Regression", logreg, "cm_logreg.png"),
                           ("Decision Tree", dtree, "cm_dtree.png")]:
    cm = confusion_matrix(y_test, model.predict(X_test_20))
    plt.figure(figsize=(4.5, 4))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues",
                xticklabels=["BENIGN", "DDoS"], yticklabels=["BENIGN", "DDoS"])
    plt.title(f"Confusion matrix — {name}")
    plt.ylabel("true"); plt.xlabel("predicted"); plt.tight_layout()
    plt.savefig(f"figures/{fname}", dpi=150); plt.show()""")

md("""## Step 11 — Save the better model
The Decision Tree usually wins here. We save it with the scaler and selector for
the real-time demo in the next step (Task 4b).""")
code("""best_name = metrics["f1"].idxmax()
best_model = {"Logistic Regression": logreg, "Decision Tree": dtree}[best_name]
joblib.dump(best_model, "models/model.joblib")
print("saved best model:", best_name)

# round-trip check: reload and predict identically on 5 rows
m2 = joblib.load("models/model.joblib")
assert (m2.predict(X_test_20[:5]) == best_model.predict(X_test_20[:5])).all()
print("joblib round-trip OK")""")

nb["cells"] = cells
nbf.write(nb, "output/lab2.ipynb")
print("wrote output/lab2.ipynb with", len(cells), "cells")
