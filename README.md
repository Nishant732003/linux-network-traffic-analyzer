# NetTrace: Linux Network Traffic Analyzer

A command-line network monitor written in C. It captures live packets with libpcap, parses Ethernet, IPv4, TCP and UDP headers by hand, tracks traffic statistics, and detects SYN floods and port scans.

## Features

- Live capture from Linux interfaces using libpcap.
- Manual header parsing with bounds checking: Ethernet, IPv4, TCP and UDP.
- Statistics: packets/bytes per protocol, TCP flag counts, top source IPs.
- Detection: SYN flood and port scan alerts using per-source sliding windows.
- Unit tests for parsers, including malformed input.

## Build and Run

Install dependencies:

```bash
sudo apt install -y libpcap-dev pkg-config build-essential
