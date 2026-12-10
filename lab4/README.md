# Lab 4 — DDoS defense with eBPF/XDP + a real-time ML pipeline

A full real-time defense cycle:

```
capture (tcpdump) -> flows (CICFlowMeter) -> classifier (DecisionTree) -> XDP filter
```

A normal-vs-malicious classifier runs in user space; detected sources are dropped
at the kernel with `xdp-filter`. A web dashboard shows the live flows and controls
the XDP filter.

This ties the two earlier labs together: the classifier and flow pipeline come
from lab 2, and the kernel-side XDP blocking from lab 3.

## Requirements

A Linux host with a recent kernel (for eBPF/XDP), Docker and Python 3. Packet
capture and `xdp-filter` need root.

## Optional: run it in a VM

Setting up the VM is **optional but useful**, especially on **macOS**, where XDP
is not available natively, and to keep everything isolated and removable. On a
Linux host you can skip this and work in the repo directly.

```bash
brew install lima
limactl start --name=lab4 --tty=false env/lima-lab4.yaml
limactl shell lab4
cp -rf "<path-to>/Lab4/." ~/lab4 && cd ~/lab4
```

The VM installs the XDP toolchain, Docker and Python automatically, and is removed
with `limactl delete lab4`.

## Python environment

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## 1. Build xdp-tools

```bash
git clone --recurse-submodules https://github.com/xdp-project/xdp-tools.git
cd xdp-tools && ./configure && make -j$(nproc) && sudo make install && sudo ldconfig
cd -
```

## 2. Start the containers

```bash
docker compose -f docker/compose.yaml up -d --build
docker exec -it lab4-client sh -lc "ping -c3 lab4-nginx; ping -c3 lab4-apache"
BR=$(ip -br link | awk '/br-/{print $1; exit}'); echo "$BR"
```

Generate normal traffic while testing (leave running in another shell):

```bash
docker exec lab4-client sh -lc 'while true; do wget -qO- -T2 http://lab4-nginx >/dev/null; wget -qO- -T2 http://lab4-apache >/dev/null; sleep 0.2; done'
```

## 3. Run the cycle from the command line

```bash
sudo .venv/bin/python pipeline/realtime_cycle.py "$BR" 8
```

Captures 8s, prints a Normal/Malicious verdict per flow, and pushes any flagged
source to the XDP filter.

## 4. Dashboard

Open **http://localhost:8000**. Two ways to run it:

**A. Docker (default).** It starts with the other containers in step 2. Simple, but
the container has no `xdp-filter`, so the **Block** buttons record the source but do
**not** install a rule in the kernel. Use this for live detection/monitoring.

**B. Host (full control).** Run it directly so it can drive the kernel filter —
Load/Unload XDP, and blocks that actually drop packets:

```bash
docker stop lab4-dashboard
sudo env PORT=8000 .venv/bin/python dashboard/app.py
```

Port 5000 is used by macOS AirPlay Receiver, so the dashboard uses 8000.

## 5. Block / drop demo

With the dashboard running (method B):

```bash
bash xdp/setup_link.sh
```

In the **Kernel XDP filter** card: select `vt0`, click **Load XDP**, enter `10.0.0.2`
and **Block**. Verify:

```bash
sudo ip netns exec att ping -c2 -W1 10.0.0.1     # 100% loss when blocked
sudo xdp-filter status                           # lists 10.0.0.2
```

## Layout

| Path | Purpose |
|------|---------|
| `env/lima-lab4.yaml` | optional Ubuntu VM (XDP toolchain + Docker + Python) |
| `xdp/` | XDP blocklist program + veth test-link scripts |
| `pipeline/` | pcap→flows, flows→classifier, and the full cycle |
| `dashboard/` | web dashboard (Flask) |
| `models/` | trained DecisionTree + scaler + selector |
| `docker/` | Nginx + Apache + client + dashboard |

## Notes

- Real-time testing uses normal traffic only, so verdicts are Normal and nothing is
  dropped; the filter is proven separately by blocking a source (step 5).
- Clean up: `docker compose -f docker/compose.yaml down`, `bash xdp/teardown_link.sh`.
