#!/usr/bin/env python3
import os
import re
import sys
import time
import threading
import collections
import subprocess
import tempfile

from flask import Flask, render_template, request, jsonify

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "pipeline"))
import realtime

app = Flask(__name__)

LOCK = threading.Lock()
STOP = threading.Event()
MONITOR = None
_FID = 0

STATE = {
    "running": False,
    "interface": None,
    "window": 5,
    "started_at": None,
    "totals": {"flows": 0, "normal": 0, "malicious": 0, "windows": 0},
    "flows": collections.deque(maxlen=120),
    "series": collections.deque(maxlen=60),
    "blocklist": {},
    "last_window": None,
    "enforce": False,
    "auto_xdp": False,
}


def sh(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except Exception as exc:
        class _R:
            returncode = 1
            stdout = ""
            stderr = str(exc)
        return _R()


def list_interfaces():
    try:
        import psutil
        names = list(psutil.net_if_addrs().keys())
    except Exception:
        out = subprocess.run(["ip", "-o", "link", "show"], capture_output=True, text=True).stdout
        names = [l.split(": ")[1].split("@")[0].strip()
                 for l in out.splitlines() if len(l.split(": ")) >= 2]
    names = [n for n in names if n != "lo"]
    names.sort(key=lambda n: (not (n.startswith("br-") or n == "docker0"), n))
    return names


def xdp_load(iface):
    return sh(["xdp-filter", "load", "-m", "skb", iface])


def xdp_unload(iface):
    return sh(["xdp-filter", "unload", iface, "--all"])


def xdp_status():
    out = sh(["xdp-filter", "status"]).stdout or ""
    loaded = []
    m = re.search(r"Loaded on interfaces:\s*\n(.*?)(?:\n\s*\n|\Z)", out, re.S)
    if m:
        for line in m.group(1).splitlines():
            tok = line.strip().split()
            if tok:
                loaded.append(tok[0])
    drops = 0
    md = re.search(r"XDP_DROP\s+(\d+)", out)
    if md:
        drops = int(md.group(1))
    ips = {}
    for line in out.splitlines():
        im = re.match(r"\s*(\d{1,3}(?:\.\d{1,3}){3})\b.*?(\d+)\s*pkts", line)
        if im:
            ips[im.group(1)] = int(im.group(2))
    return {"loaded_ifaces": loaded, "drops": drops, "ips": ips, "raw": out.strip()}


def block_ip(ip, manual=False):
    sh(["xdp-filter", "ip", ip, "-m", "src"])
    with LOCK:
        b = STATE["blocklist"].setdefault(ip, {"count": 0, "since": time.time(), "manual": manual})
        b["count"] += 1
        if manual:
            b["manual"] = True


def monitor_loop(interface, window):
    global _FID
    while not STOP.is_set():
        pcap = tempfile.mkstemp(suffix=".pcap")[1]
        subprocess.run(["timeout", str(window), "tcpdump", "-i", interface,
                        "-w", pcap, "-U", "ip and (tcp or udp)"], capture_output=True)
        try:
            rows = realtime.extract_and_classify(pcap)
        except Exception:
            rows = []
        finally:
            try:
                os.remove(pcap)
            except OSError:
                pass

        now = time.time()
        w_norm = sum(1 for r in rows if r["result"] == "Normal")
        w_mal = len(rows) - w_norm
        with LOCK:
            for r in rows:
                _FID += 1
                r["id"] = _FID
                r["at"] = now
                STATE["flows"].appendleft(r)
            STATE["series"].append({"t": int(now), "normal": w_norm, "malicious": w_mal})
            STATE["totals"]["flows"] += len(rows)
            STATE["totals"]["normal"] += w_norm
            STATE["totals"]["malicious"] += w_mal
            STATE["totals"]["windows"] += 1
            STATE["last_window"] = {"normal": w_norm, "malicious": w_mal, "at": now}
            mal_ips = {r["src_ip"] for r in rows if r["result"] == "Malicious"}
        for ip in mal_ips:
            block_ip(ip)

        if STOP.wait(0.2):
            break


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/interfaces")
def api_interfaces():
    return jsonify(list_interfaces())


@app.route("/api/start", methods=["POST"])
def api_start():
    global MONITOR
    data = request.get_json(force=True, silent=True) or {}
    iface = data.get("interface")
    try:
        window = max(1, min(30, int(data.get("window", 5))))
    except (TypeError, ValueError):
        window = 5
    if not iface:
        return jsonify({"ok": False, "error": "no interface"}), 400
    if STATE["running"]:
        return jsonify({"ok": True})
    enforce = bool(data.get("enforce"))
    STOP.clear()
    auto = xdp_load(iface).returncode == 0 if enforce else False
    with LOCK:
        STATE.update(running=True, interface=iface, window=window,
                     started_at=time.time(), enforce=enforce, auto_xdp=auto)
    MONITOR = threading.Thread(target=monitor_loop, args=(iface, window), daemon=True)
    MONITOR.start()
    return jsonify({"ok": True, "auto_xdp": auto})


@app.route("/api/stop", methods=["POST"])
def api_stop():
    STOP.set()
    with LOCK:
        STATE["running"] = False
        auto = STATE.get("auto_xdp")
        iface = STATE.get("interface")
    if auto and iface:
        xdp_unload(iface)
        with LOCK:
            STATE["auto_xdp"] = False
    return jsonify({"ok": True})


@app.route("/api/block", methods=["POST"])
def api_block():
    data = request.get_json(force=True, silent=True) or {}
    ip = (data.get("ip") or "").strip()
    if not ip:
        return jsonify({"ok": False, "error": "no ip"}), 400
    block_ip(ip, manual=True)
    return jsonify({"ok": True})


@app.route("/api/unblock", methods=["POST"])
def api_unblock():
    data = request.get_json(force=True, silent=True) or {}
    ip = (data.get("ip") or "").strip()
    if not ip:
        return jsonify({"ok": False, "error": "no ip"}), 400
    sh(["xdp-filter", "ip", ip, "-m", "src", "-r"])
    with LOCK:
        STATE["blocklist"].pop(ip, None)
    return jsonify({"ok": True})


@app.route("/api/xdp/load", methods=["POST"])
def api_xdp_load():
    data = request.get_json(force=True, silent=True) or {}
    iface = data.get("interface") or STATE["interface"]
    if not iface:
        return jsonify({"ok": False, "error": "no interface"}), 400
    r = xdp_load(iface)
    ok = r.returncode == 0 or "already" in (r.stderr or "").lower()
    return jsonify({"ok": ok, "msg": (r.stderr or r.stdout or "").strip()})


@app.route("/api/xdp/unload", methods=["POST"])
def api_xdp_unload():
    data = request.get_json(force=True, silent=True) or {}
    iface = data.get("interface") or STATE["interface"]
    if not iface:
        return jsonify({"ok": False, "error": "no interface"}), 400
    r = xdp_unload(iface)
    return jsonify({"ok": r.returncode == 0, "msg": (r.stderr or r.stdout or "").strip()})


@app.route("/api/reset", methods=["POST"])
def api_reset():
    with LOCK:
        STATE["flows"].clear()
        STATE["series"].clear()
        STATE["blocklist"].clear()
        STATE["totals"] = {"flows": 0, "normal": 0, "malicious": 0, "windows": 0}
        STATE["last_window"] = None
    return jsonify({"ok": True})


@app.route("/api/state")
def api_state():
    xdp = xdp_status()
    with LOCK:
        uptime = int(time.time() - STATE["started_at"]) if STATE["started_at"] else 0
        iface = STATE["interface"]
        loaded = (iface in xdp["loaded_ifaces"]) if iface else bool(xdp["loaded_ifaces"])
        blocklist = [
            {"ip": ip, "hits": xdp["ips"].get(ip, 0), **info}
            for ip, info in sorted(STATE["blocklist"].items(), key=lambda kv: -kv[1]["count"])
        ]
        return jsonify({
            "running": STATE["running"],
            "interface": iface,
            "window": STATE["window"],
            "uptime": uptime,
            "enforce": STATE.get("enforce", False),
            "totals": STATE["totals"],
            "last_window": STATE["last_window"],
            "series": list(STATE["series"]),
            "flows": list(STATE["flows"])[:60],
            "blocklist": blocklist,
            "xdp": {"loaded": loaded, "loaded_ifaces": xdp["loaded_ifaces"],
                    "drops": xdp["drops"], "raw": xdp["raw"]},
        })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8000")), threaded=True)
