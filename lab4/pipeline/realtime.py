#!/usr/bin/env python3
import os
import sys
import json
import tempfile

import pandas as pd
import joblib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MODELS = os.path.join(ROOT, "models")

sys.path.insert(0, HERE)
import pcap_to_flows

NAME_MAP = {
    "Destination Port": "dst_port",
    "Total Length of Fwd Packets": "totlen_fwd_pkts",
    "Fwd Packet Length Max": "fwd_pkt_len_max",
    "Fwd Packet Length Mean": "fwd_pkt_len_mean",
    "Bwd Packet Length Max": "bwd_pkt_len_max",
    "Bwd Packet Length Min": "bwd_pkt_len_min",
    "Bwd Packet Length Mean": "bwd_pkt_len_mean",
    "Bwd Packet Length Std": "bwd_pkt_len_std",
    "Bwd IAT Total": "bwd_iat_tot",
    "Min Packet Length": "pkt_len_min",
    "Max Packet Length": "pkt_len_max",
    "Packet Length Mean": "pkt_len_mean",
    "Packet Length Std": "pkt_len_std",
    "Packet Length Variance": "pkt_len_var",
    "URG Flag Count": "urg_flag_cnt",
    "Average Packet Size": "pkt_size_avg",
    "Avg Fwd Segment Size": "fwd_seg_size_avg",
    "Avg Bwd Segment Size": "bwd_seg_size_avg",
    "Subflow Fwd Bytes": "subflow_fwd_byts",
    "min_seg_size_forward": "fwd_seg_size_min",
}

_model = _scaler = _selector = _selected = None


def _load():
    global _model, _scaler, _selector, _selected
    if _model is None:
        _model = joblib.load(os.path.join(MODELS, "model.joblib"))
        _scaler = joblib.load(os.path.join(MODELS, "scaler.joblib"))
        _selector = joblib.load(os.path.join(MODELS, "selector.joblib"))
        _selected = json.load(open(os.path.join(MODELS, "features.json")))
    return _model, _scaler, _selector, _selected


def classify_csv(flow_csv):
    model, scaler, selector, selected = _load()
    flows = pd.read_csv(flow_csv)
    if flows.empty:
        return []

    full_cols = list(scaler.feature_names_in_)
    frame = pd.DataFrame(0.0, index=flows.index, columns=full_cols)
    for ds_name in selected:
        cfm = NAME_MAP.get(ds_name)
        if cfm and cfm in flows.columns:
            frame[ds_name] = pd.to_numeric(flows[cfm], errors="coerce").fillna(0.0).values

    pred = model.predict(selector.transform(scaler.transform(frame)))
    labels = ["Normal", "Malicious"]

    def col(name):
        return flows[name].astype(str).tolist() if name in flows.columns else ["?"] * len(flows)

    s_ip, s_pt = col("src_ip"), col("src_port")
    d_ip, d_pt = col("dst_ip"), col("dst_port")
    ts = col("timestamp")
    return [
        {"src_ip": s_ip[i], "src_port": s_pt[i], "dst_ip": d_ip[i],
         "dst_port": d_pt[i], "timestamp": ts[i], "result": labels[int(pred[i])]}
        for i in range(len(pred))
    ]


def extract_and_classify(pcap_path):
    fd, csv_path = tempfile.mkstemp(suffix=".csv")
    os.close(fd)
    try:
        pcap_to_flows.main(pcap_path, csv_path)
        return classify_csv(csv_path)
    finally:
        try:
            os.remove(csv_path)
        except OSError:
            pass


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: realtime.py <capture.pcap>")
        sys.exit(1)
    rows = extract_and_classify(sys.argv[1])
    n_mal = sum(r["result"] == "Malicious" for r in rows)
    print(f"{len(rows)} flows  ->  Normal: {len(rows) - n_mal}   Malicious: {n_mal}")
    for i, r in enumerate(rows):
        print(f"  flow {i:>3}  {r['result']:<9}  {r['src_ip']}:{r['src_port']} -> {r['dst_ip']}:{r['dst_port']}")
