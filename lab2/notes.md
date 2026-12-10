# lab 2 notes

cic-ids-2017 friday ddos csv. preprocessing + two classifiers (task 3/4), then a
small real-time path pcap -> flows -> verdict (task 4b).

## dataset

- the column names have leading spaces (e.g. `" Label"`), strip them right after
  read_csv or every later column lookup fails.
- a few throughput columns (`Flow Bytes/s`, `Flow Packets/s`) hold inf / NaN;
  replace inf with NaN and drop those rows, it's a tiny fraction of the data.
- split into train/test *before* scaling and feature selection, so the scaler
  and selector only ever see the training rows (otherwise test accuracy leaks and
  comes out unrealistically high).

## cicflowmeter + scapy

with scapy >= 2.6 two things break in cicflowmeter and `pcap_to_flows.py` works
around both:

- `packet.time` comes back as an EDecimal and the stdlib
  `datetime.fromtimestamp` rejects it -> we wrap it and pin the time to a plain
  Decimal.
- the end-of-file flush is never called on short captures, so the csv comes out
  empty -> we call `garbage_collect()` ourselves at the end.

## real-time demo

- captures are pcapng, cicflowmeter wants pcap -> `editcap -F pcap` first
  (`run_demo.sh` does this).
- the dataset and cicflowmeter use different column names, so `predict_flows.py`
  maps the 20 selected features before applying the saved scaler.

## reused later

`output/models/` (model + scaler + selector + feature list) and the
`preprocessed_data.npz` built by the notebook are reused in **lab 3** (same data
for the classifier comparison) and **lab 4** (same pipeline, live). keep them in
sync if the preprocessing changes.
