# IAM

**Internet Aggregator for Multi-Link on Linux (IAM on Linux)**

IAM uses all of your network adapters at once through one virtual interface. It is written in C++17 and needs no libraries.

## Overview

Each new connection (a *flow*) goes to the least busy adapter. Its source address and port are rewritten to that adapter's (a small NAT), and the connection stays on that adapter. Many connections together add up the speed of all adapters.

## How it works

```
apps --> IAM virtual adapter (TUN, takes the default route) --> IAM program --> raw socket on ONE real adapter --> internet
apps <-- IAM virtual adapter <-- IAM program (maps the reply back) <-- packet socket on that adapter <-- internet
```

- IAM creates a virtual adapter named `IAM` and routes all traffic into it.
- For every new connection it picks the least busy real adapter (flows per weight) and rewrites the packet so it leaves through that adapter.
- Replies are read on that adapter, translated back, and handed to the application, which never notices.

## Requirements

- Linux
- Root access (run with `sudo`)
- `ip` (iproute2) and `iptables` available at run time
- To build: a C++17 compiler and `make`

## Build

```
make
```

Or, without the Makefile:

```
g++ -std=c++17 -O2 -o IAM IAM_on_linux.cpp
```

## Usage

```
sudo ./IAM [-i eth0,wlan0:2] [-v] [--list]
```

| Option | Description |
|---|---|
| `-i`, `--iface` | Adapters to use, comma separated, as `name[:weight]` (for example `eth0,wlan0:2`). A higher weight gets more connections. If omitted, adapters with a default route are used automatically. |
| `-v` | Verbose: log every new connection and the adapter it was given. |
| `--list` | Show the detected adapters (name, IP, MTU, weight) and exit. |
| `-h` | Show the usage line. |

Examples:

```
sudo ./IAM --list
sudo ./IAM
sudo ./IAM -i eth0,wlan0:2 -v
```

While running, IAM prints the total and per-adapter throughput (Mbit/s) and the number of flows on each adapter every 5 seconds.

## Stop

Press `Ctrl+C`. Everything is undone: the virtual adapter, its routes and the firewall rules are removed, and normal networking is restored.

## Notes

- IPv4 only (TCP, UDP and ICMP echo). Fragmented packets are not handled.
- One connection stays on one adapter, so the speed gain comes from many connections running at the same time (browsers, parallel downloads), not from a single transfer.
- While running, IAM adds a firewall rule on each adapter that drops inbound TCP/UDP on ports 61000-65535, the range it uses for translated connections.
- The virtual adapter uses the address `10.77.0.1/24`.
