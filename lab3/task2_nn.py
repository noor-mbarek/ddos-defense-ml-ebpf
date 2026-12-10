import time
import numpy as np
from tensorflow import keras
from tensorflow.keras import layers

from utils import SEED, load_data, evaluate, save_json

X_train, X_test, y_train, y_test = load_data()
EPOCHS = 20
BATCH = 512


def mlp():
    return keras.Sequential([
        layers.Input((20,)),
        layers.Dense(64, activation="relu"),
        layers.Dropout(0.2),
        layers.Dense(32, activation="relu"),
        layers.Dense(1, activation="sigmoid"),
    ])


def lstm():
    return keras.Sequential([
        layers.Input((20, 1)),
        layers.LSTM(32),
        layers.Dropout(0.2),
        layers.Dense(16, activation="relu"),
        layers.Dense(1, activation="sigmoid"),
    ])


def cnn():
    return keras.Sequential([
        layers.Input((20, 1)),
        layers.Conv1D(32, 3, activation="relu", padding="same"),
        layers.Conv1D(64, 3, activation="relu", padding="same"),
        layers.MaxPooling1D(2),
        layers.Flatten(),
        layers.Dropout(0.2),
        layers.Dense(32, activation="relu"),
        layers.Dense(1, activation="sigmoid"),
    ])


# lstm and cnn get the 20 features as a sequence of length 20
nets = {"MLP": (mlp, False), "LSTM": (lstm, True), "CNN (1D)": (cnn, True)}

results, scores, history = {}, {}, {}
for name, (build, as_seq) in nets.items():
    keras.utils.set_random_seed(SEED)
    Xtr = X_train[..., None] if as_seq else X_train
    Xte = X_test[..., None] if as_seq else X_test

    model = build()
    model.compile(optimizer="adam", loss="binary_crossentropy", metrics=["accuracy"])

    t = time.time()
    h = model.fit(Xtr, y_train, epochs=EPOCHS, batch_size=BATCH,
                  validation_split=0.1, verbose=2)
    fit_time = time.time() - t

    t = time.time()
    score = model.predict(Xte, batch_size=2048, verbose=0).ravel()
    pred_time = time.time() - t

    results[name] = evaluate(y_test, score, (score >= 0.5).astype(int), fit_time, pred_time)
    results[name]["params"] = int(model.count_params())
    scores[name] = score
    history[name] = {k: [float(v) for v in vals] for k, vals in h.history.items()}
    print(name, results[name]["accuracy"], results[name]["f1"])

save_json(results, "results/task2.json")
save_json(history, "results/task2_history.json")
np.savez_compressed("results/scores_task2.npz", y_test=y_test, **scores)
