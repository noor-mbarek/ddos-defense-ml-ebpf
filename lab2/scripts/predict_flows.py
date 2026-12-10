#!/usr/bin/env python3
import sys
import json
import numpy as np
import pandas as pd
import joblib

MODELS = "output/models"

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


def main(flow_csv: str) -> int:
    model = joblib.load(f"{MODELS}/model.joblib")
    scaler = joblib.load(f"{MODELS}/scaler.joblib")
    selector = joblib.load(f"{MODELS}/selector.joblib")
    selected = json.load(open(f"{MODELS}/features.json"))

    flows = pd.read_csv(flow_csv)
    if flows.empty:
        print("no flows in", flow_csv)
        return 1

    full_cols = list(scaler.feature_names_in_)
    frame = pd.DataFrame(0.0, index=flows.index, columns=full_cols)

    missing = []
    for ds_name in selected:
        cfm = NAME_MAP.get(ds_name)
        if cfm and cfm in flows.columns:
            frame[ds_name] = pd.to_numeric(flows[cfm], errors="coerce").fillna(0.0).values
        else:
            missing.append(ds_name)
    if missing:
        print("WARNING: no CICFlowMeter column for:", missing)

    X = selector.transform(scaler.transform(frame))
    pred = model.predict(X)

    labels = np.array(["BENIGN", "DDoS"])
    n_ddos = int(pred.sum())
    print(f"\n{len(pred)} flows analysed  ->  BENIGN: {len(pred)-n_ddos}   DDoS: {n_ddos}\n")
    show = flows.get("dst_ip", pd.Series(["?"] * len(pred)))
    port = flows.get("dst_port", pd.Series(["?"] * len(pred)))
    for i, p in enumerate(pred):
        print(f"  flow {i:>3}  ->  {labels[p]:<7}  (dst {show.iloc[i]}:{port.iloc[i]})")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: predict_flows.py flows/live_flows.csv")
    sys.exit(main(sys.argv[1]))
