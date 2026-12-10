# Lab 3 — DDoS classifiers + XDP filter

Two parts:

- ML models (classic + neural nets) compared for benign/DDoS detection, on the
  CIC-IDS-2017 Friday DDoS data preprocessed in lab 2
- a small XDP filter that drops packets from blocked source IPs in the kernel

## ML (Tasks 1–3)

Put `preprocessed_data.npz` from lab 2 in `data/`, then:

    pip install -r requirements.txt
    python task1_classic.py     # naive bayes, gradient boosting, adaboost, k-NN, SVM (+ logreg/tree as reference)
    python task2_nn.py          # MLP, LSTM, 1D CNN
    python task3_compare.py     # comparison table + figures

Seed is 42; the networks vary a little between runs. Metrics land in
`results/*.json`, figures in `results/*.png`, and the console output of our runs
is kept in `logs/`.

## XDP filter (Tasks 4–5)

In `xdp/`. The program drops packets whose source IPv4 is in a BPF blocklist map,
in the driver before the kernel stack, tested over a veth pair:

    cd xdp
    clang -O2 -g -Wall -target bpf -c xdp_ddos_filter.c -o xdp_ddos_filter.o
    ./setup_link.sh
    sudo xdp-loader load -m skb vt0 xdp_ddos_filter.o
    sudo bpftool map update name blocklist key hex 0a 00 00 02 value hex 00 00 00 00 00 00 00 00
    sudo ip netns exec att ping -c3 -W1 10.0.0.1      # 100% loss once blocked
    ./teardown_link.sh

Needs a Linux host with `xdp-tools` and `bpftool` (root required). `xdp/notes.md`
has the full xdp-tools build and the test logs. This filter is the basis for the
kernel-side blocking in lab4.
