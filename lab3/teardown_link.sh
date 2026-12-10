#!/bin/bash
sudo xdp-loader unload vt0 --all 2>/dev/null || true
sudo xdp-filter unload vt0 --all 2>/dev/null || true
sudo ip netns del att 2>/dev/null || true
sudo ip link del vt0 2>/dev/null || true
echo "link removed"
