#!/bin/bash
set -e

sudo ip netns add att
sudo ip link add vt0 type veth peer name vt1
sudo ip link set vt1 netns att

sudo ip addr add 10.0.0.1/24 dev vt0
sudo ip link set vt0 up

sudo ip netns exec att ip addr add 10.0.0.2/24 dev vt1
sudo ip netns exec att ip link set vt1 up
sudo ip netns exec att ip link set lo up

echo "link up:  vt0 (host, 10.0.0.1)  <->  vt1 (ns att, 10.0.0.2)"
