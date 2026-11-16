# Network Packet Sniffer

A small, production-minded IPv4 packet-sniffing CLI for **authorized** troubleshooting, education, and lab work. It uses Python's `socket` and `struct` modules to decode IPv4, TCP, UDP, and ICMP headers and Rich to render a bounded live dashboard.

> **Legal and ethical notice:** Only capture traffic on systems and networks that you own or have explicit permission to monitor. Packet contents can contain credentials, personal data, and confidential business information. Do not use this tool to bypass access controls or intercept traffic unlawfully. When in doubt, use a local lab or loopback (`127.0.0.1`) only and follow applicable wiretapping, privacy, and computer-misuse laws.

## Features

- IPv4 raw socket capture using `socket.AF_INET`, `socket.SOCK_RAW`, and `socket.IPPROTO_IP`.
- Layered parsing with `struct`:
  - IPv4 version, header length, total size, TTL, protocol, source, and destination.
  - TCP ports, sequence number, data offset, and common flags.
  - UDP ports and datagram length.
  - ICMP type and code.
  - Bounded payload previews in printable ASCII and hex.
- Optional Ethernet II parser (`parse_ethernet_frame`) for callers that provide link-layer frames. An `AF_INET` raw socket returns an IP datagram, not the Ethernet header; the CLI therefore starts parsing at IPv4. Capturing Ethernet headers requires a link-layer backend such as Linux `AF_PACKET` or a pcap library and is intentionally outside this minimal AF_INET implementation.
- Filters for protocol, IPv4 address, and ports.
- Rich live table with protocol colors and capture statistics.
- Bounded queue and rolling table to avoid unbounded memory growth.
- Graceful privilege and shutdown handling.

## Requirements

- Python 3.10+.
- Administrator privileges on Windows, or root / suitable raw-socket capabilities on Linux and macOS.
- `rich` from `requirements.txt`.

## Installation

```bash
cd network-packet-sniffer
python3 -m venv .venv
. .venv/bin/activate             # Windows PowerShell: .venv\\Scripts\\Activate.ps1
python -m pip install -r requirements.txt
```

## Usage

The default bind address is loopback, which is the safest starting point:

```bash
# Linux/macOS
sudo .venv/bin/python main.py --interface 127.0.0.1

# Windows: open an elevated PowerShell first
python main.py --interface 127.0.0.1
```

Bind to a local IPv4 address assigned to an authorized interface:

```bash
sudo python main.py --interface 192.0.2.10
```

Filter examples:

```bash
# TCP only
sudo python main.py --protocol TCP

# HTTP and HTTPS destination/source ports
sudo python main.py --port 80 --port 443

# Traffic involving one host, with a compact non-live output
sudo python main.py --ip 127.0.0.1 --no-dashboard

# Show payload previews (treat output as sensitive)
sudo python main.py --protocol TCP --payload
```

Stop with `Ctrl-C`. The capture worker closes its socket and exits without retaining an unlimited packet history.

## How it works

Network data is encapsulated as it moves down the OSI stack. An application creates bytes, TCP or UDP adds a transport header, IPv4 adds a network-layer header, and a link-layer technology such as Ethernet normally carries the resulting frame. On receipt, the process reverses that order: the parser validates the IPv4 header, uses its protocol field to select TCP/UDP/ICMP decoding, and treats remaining bytes as payload.

This project intentionally uses an IPv4 raw socket. The call `socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)` requests packets at the IP layer. Consequently, the operating system supplies the IPv4 datagram to Python, not necessarily the Ethernet source/destination MAC addresses. The included Ethernet parser documents and supports the frame layout for a future link-layer input path without pretending that AF_INET exposes it.

The IPv4 first byte contains version and Internet Header Length (IHL). IHL is measured in 32-bit words, so the parser multiplies it by four. TCP's data offset is interpreted similarly. All network headers are big-endian; the format strings use `!` in `struct` to enforce network byte order.

## Privilege and platform notes

Raw sockets are privileged because they can expose traffic outside an ordinary application's connection. The CLI checks for Administrator on Windows and effective UID 0 on Linux/macOS before opening the socket. On Linux, a carefully scoped alternative is granting the interpreter only the required capabilities, for example with an administrator-approved deployment process; avoid broad permission changes on shared systems.

The `--interface` option is an IPv4 bind address because `AF_INET` raw sockets bind to an IP address, not a friendly adapter name. On Windows, raw socket behavior and available traffic may vary by OS version and network driver. For full cross-platform link-layer capture, use a vetted pcap/Npcap integration and preserve the same authorization controls.

## Defensive design details

- `recv(65535)` bounds each read to the largest IPv4 packet size.
- A bounded queue prevents a fast producer from growing memory without limit when the terminal is slow.
- The dashboard stores only `--max-rows` packets (default 25, maximum 500).
- Malformed and truncated packets are rejected rather than indexed unsafely.
- Filtering happens before packets enter the display queue.
- Payload output is opt-in because it may contain sensitive data.
- Socket timeouts let the worker observe shutdown without busy-spinning.

## Development checks

```bash
python -m py_compile main.py
python main.py --help
```

A non-privileged environment should produce a clear privilege message rather than attempting capture. For parser-only testing, import `parse_ipv4_packet` and feed it synthetic byte strings in a controlled test suite; do not generate or capture traffic on networks without authorization.

## Limitations and safe extensions

This is an IPv4 educational/diagnostic tool. It does not decrypt TLS, reconstruct application sessions, reassemble IP fragments, decode IPv6, or write PCAP files. A production monitoring system should add formal tests, structured logging with redaction, IP-fragment reassembly controls, IPv6 support, rate limiting, and a reviewed pcap backend. Any extension that broadens visibility should undergo security, privacy, and legal review first.
