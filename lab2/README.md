# Lab 2 — ML DDoS detection

Train a classifier on the CIC-IDS-2017 DDoS dataset (Task 3 preprocessing, Task 4
classification), then reuse the same model to label new flows:

    pcap -> CICFlowMeter flows -> model -> benign / DDoS

## Run

Open the notebook (Task 3 + 4):

    docker compose -f docker/compose.yaml up --build
    # JupyterLab at http://127.0.0.1:8888  (token: lab2)

Classify a capture end to end:

    ./run_demo.sh captures/live.pcapng

## Files

- `output/lab2.ipynb` — training and evaluation notebook
- `output/models/` — saved model, scaler, feature selector, feature list
- `scripts/pcap_to_flows.py` — pcap to CICFlowMeter CSV
- `scripts/predict_flows.py` — classify a flow CSV with the saved model
- `scripts/build_notebook.py` — regenerate the notebook
- `notes.md` — gotchas (cicflowmeter/scapy workarounds, dataset quirks)

The raw dataset (~77 MB) is not committed; drop the CIC-IDS-2017 CSV in `dataset/`
to retrain.

The saved model in `output/models/` and the preprocessed data carry into lab 3
(same data, more classifiers) and lab 4 (same pipeline, live).
