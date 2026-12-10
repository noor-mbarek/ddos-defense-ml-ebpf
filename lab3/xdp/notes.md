# xdp notes (task 4 and 5)

tested on ubuntu 24.04, kernel 6.18, as root. xdp mode: generic (skb) on a veth pair.
native mode and speed were not tested.

## build xdp-tools

```
apt-get install clang llvm libelf-dev zlib1g-dev libpcap-dev m4 pkg-config \
                gcc-multilib libc6-dev-i386 libbpf-dev
git clone --recurse-submodules https://github.com/xdp-project/xdp-tools.git
cd xdp-tools
./configure
make
make install
```

problems we had:

- first `./configure` said bpftool was missing ("not building all tools"), only
  xdp-loader, xdp-filter and xdpdump were built. there is no bpftool package on
  ubuntu 24.04, it comes with `linux-tools-generic`. after installing it:
  `make clean && ./configure && make` built all 7 tools.
- `xdp-filter load` failed with "Couldn't find a BPF file with name xdpfilt_alw_all.o"
  until we ran `make install`.
- the bpf filesystem has to be mounted: `mount -t bpf bpf /sys/fs/bpf`

output of the first configure run: `logs/xdp_tools_configure.log`

## compile our filter

```
clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 \
      -I/usr/include/x86_64-linux-gnu -c xdp_ddos_filter.c -o xdp_ddos_filter.o
```

## test setup (veth + namespace)

```
ip netns add att
ip link add vt0 type veth peer name vt1
ip link set vt1 netns att
ip addr add 10.0.0.1/24 dev vt0 && ip link set vt0 up
ip netns exec att ip addr add 10.0.0.2/24 dev vt1
ip netns exec att ip link set vt1 up
```

## our filter

```
xdp-loader load -m skb vt0 xdp_ddos_filter.o
ip netns exec att ping -c3 10.0.0.1                  # works
bpftool map update name blocklist key hex 0a 00 00 02 value hex 00 00 00 00 00 00 00 00
ip netns exec att ping -c3 10.0.0.1                  # 100% loss
bpftool map dump name blocklist
bpftool map dump name counters                       # key 0 = pass, key 1 = drop
bpftool map delete name blocklist key hex 0a 00 00 02
ip netns exec att ping -c2 10.0.0.1                  # works again
xdp-loader unload vt0 --all
```

output: `logs/xdp_own_filter_test.log`

## xdp-filter from xdp-tools

```
xdp-filter load -m skb vt0
xdp-filter ip 10.0.0.2 -m src
ip netns exec att ping -c2 10.0.0.1                  # dropped
xdp-filter status
xdp-filter unload vt0
```

output: `logs/xdp_tools_filter_test.log`
