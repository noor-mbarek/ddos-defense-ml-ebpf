import time
import numpy as np
from sklearn.naive_bayes import GaussianNB
from sklearn.ensemble import GradientBoostingClassifier, AdaBoostClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.svm import SVC
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier

from utils import SEED, load_data, evaluate, save_json

X_train, X_test, y_train, y_test = load_data()
print(X_train.shape, X_test.shape)

models = {
    "Gaussian NB": GaussianNB(),
    "Gradient Boosting": GradientBoostingClassifier(n_estimators=100, random_state=SEED),
    "AdaBoost": AdaBoostClassifier(n_estimators=100, random_state=SEED),
    "k-NN (k=5)": KNeighborsClassifier(n_neighbors=5),
    "SVM (RBF)": SVC(kernel="rbf", random_state=SEED),  # slow, a few minutes
    # the two models from lab 2, only as reference
    "Logistic Regression": LogisticRegression(max_iter=1000, random_state=SEED),
    "Decision Tree": DecisionTreeClassifier(random_state=SEED),
}

results, scores = {}, {}
for name, model in models.items():
    t = time.time()
    model.fit(X_train, y_train)
    fit_time = time.time() - t

    t = time.time()
    if hasattr(model, "predict_proba"):
        score = model.predict_proba(X_test)[:, 1]
        pred = (score >= 0.5).astype(int)
    else:
        score = model.decision_function(X_test)
        pred = (score > 0).astype(int)
    pred_time = time.time() - t

    results[name] = evaluate(y_test, score, pred, fit_time, pred_time)
    scores[name] = score
    print(name, results[name]["accuracy"], results[name]["f1"], f"{fit_time:.1f}s")

save_json(results, "results/task1.json")
np.savez_compressed("results/scores_task1.npz", y_test=y_test, **scores)
