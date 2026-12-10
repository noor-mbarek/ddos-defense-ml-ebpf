# Lab 3 — XDP packet filter (Task 5)

Task 5 of a group lab, the part I did. A small XDP program drops packets whose
source IPv4 is in a BPF blocklist map, in the driver before the kernel stack. It
is tested over a veth pair instead of a real NIC.

## Run

Needs a Linux host with `xdp-tools` and `bpftool` (root required).

    clang -O2 -g -Wall -target bpf -c xdp_ddos_filter.c -o xdp_ddos_filter.o
    ./setup_link.sh
    sudo xdp-loader load -m skb vt0 xdp_ddos_filter.o

Add 10.0.0.2 to the blocklist and a ping from the `att` namespace goes from 0 to
100% loss:

    sudo bpftool map update name blocklist key hex 0a 00 00 02 value hex 00 00 00 00 00 00 00 00
    sudo ip netns exec att ping -c3 -W1 10.0.0.1
    ./teardown_link.sh

`xdp-filter` (ships with xdp-tools) does the same without writing C:

    sudo xdp-filter load -m skb vt0
    sudo xdp-filter ip 10.0.0.2 -m src

This program is the basis for the kernel-side blocking in lab4.
