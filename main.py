#!/usr/bin/env python3
"""Network Packet Sniffer: authorized IPv4 raw-socket capture with a Rich dashboard.

Use only on networks and systems for which you have explicit authorization.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import ipaddress
import os
import queue
import socket
import struct
import sys
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from typing import Optional

try:
    from rich.console import Console, Group
    from rich.live import Live
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
except ImportError as exc:  # pragma: no cover - helpful CLI failure path
    raise SystemExit("Missing dependency: install with `python -m pip install -r requirements.txt`") from exc


IPV4_HEADER = struct.Struct("!BBHHHBBH4s4s")
TCP_HEADER_MIN = struct.Struct("!HHIIHHHH")
UDP_HEADER = struct.Struct("!HHHH")
ICMP_HEADER = struct.Struct("!BBH")
ETHERNET_HEADER = struct.Struct("!6s6sH")
PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}
TCP_FLAGS = ((0x002, "SYN"), (0x010, "ACK"), (0x001, "FIN"), (0x004, "RST"), (0x008, "PSH"), (0x020, "URG"))


@dataclass(frozen=True)
class EthernetFrame:
    source_mac: str
    destination_mac: str
    ethertype: int
    payload: bytes


@dataclass(frozen=True)
class Packet:
    timestamp: dt.datetime
    source_ip: str
    destination_ip: str
    protocol: str
    source_port: Optional[int]
    destination_port: Optional[int]
    size: int
    summary: str
    payload: bytes
    raw: bytes

    @property
    def endpoint_summary(self) -> str:
        source = f"{self.source_ip}:{self.source_port}" if self.source_port is not None else self.source_ip
        destination = f"{self.destination_ip}:{self.destination_port}" if self.destination_port is not None else self.destination_ip
        return f"{source} -> {destination}"


class PacketParseError(ValueError):
    """Raised for truncated or unsupported packet data."""


def mac_address(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


def parse_ethernet_frame(data: bytes) -> EthernetFrame:
    """Parse an Ethernet II frame; useful with AF_PACKET/pcap input."""
    if len(data) < ETHERNET_HEADER.size:
        raise PacketParseError("truncated Ethernet header")
    destination, source, ethertype = ETHERNET_HEADER.unpack_from(data)
    return EthernetFrame(mac_address(source), mac_address(destination), ethertype, data[ETHERNET_HEADER.size :])


def parse_ipv4_packet(data: bytes, *, timestamp: Optional[dt.datetime] = None) -> Packet:
    """Parse an IPv4 datagram returned by an AF_INET raw socket."""
    if len(data) < IPV4_HEADER.size:
        raise PacketParseError("truncated IPv4 header")
    version_ihl, tos, total_length, identification, fragment_flags, ttl, protocol_number, checksum, source_raw, destination_raw = IPV4_HEADER.unpack_from(data)
    version = version_ihl >> 4
    header_length = (version_ihl & 0x0F) * 4
    if version != 4 or header_length < IPV4_HEADER.size or len(data) < header_length:
        raise PacketParseError("invalid IPv4 version or header length")
    if total_length < header_length:
        raise PacketParseError("invalid IPv4 total length")

    source_ip = socket.inet_ntoa(source_raw)
    destination_ip = socket.inet_ntoa(destination_raw)
    packet_end = min(total_length, len(data))
    transport = data[header_length:packet_end]
    protocol = PROTOCOL_NAMES.get(protocol_number, f"PROTO-{protocol_number}")
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    summary = f"IPv4 header={header_length}B ttl={ttl}"
    payload = transport

    if protocol == "TCP":
        if len(transport) < TCP_HEADER_MIN.size:
            raise PacketParseError("truncated TCP header")
        source_port, destination_port, sequence, acknowledgement, offset_flags, window, tcp_checksum, urgent = TCP_HEADER_MIN.unpack_from(transport)
        tcp_header_length = ((offset_flags >> 12) & 0xF) * 4
        if tcp_header_length < TCP_HEADER_MIN.size or len(transport) < tcp_header_length:
            raise PacketParseError("invalid TCP header length")
        flags = offset_flags & 0x01FF
        flag_text = ",".join(name for mask, name in TCP_FLAGS if flags & mask) or "none"
        payload = transport[tcp_header_length:]
        summary = f"seq={sequence} flags={flag_text} payload={len(payload)}B"
    elif protocol == "UDP":
        if len(transport) < UDP_HEADER.size:
            raise PacketParseError("truncated UDP header")
        source_port, destination_port, udp_length, udp_checksum = UDP_HEADER.unpack_from(transport)
        payload = transport[UDP_HEADER.size:]
        summary = f"datagram={udp_length}B payload={len(payload)}B"
    elif protocol == "ICMP":
        if len(transport) < ICMP_HEADER.size:
            raise PacketParseError("truncated ICMP header")
        icmp_type, icmp_code, icmp_checksum = ICMP_HEADER.unpack_from(transport)
        payload = transport[ICMP_HEADER.size:]
        summary = f"type={icmp_type} code={icmp_code} payload={len(payload)}B"
    else:
        summary = f"protocol={protocol_number} payload={len(payload)}B"

    return Packet(timestamp or dt.datetime.now().astimezone(), source_ip, destination_ip, protocol, source_port, destination_port, packet_end, summary, payload, data[:packet_end])


def payload_preview(payload: bytes, max_bytes: int = 48) -> str:
    sample = payload[:max_bytes]
    ascii_text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in sample)
    hex_text = sample.hex(" ")
    return f"ASCII: {ascii_text or '(empty)'} | HEX: {hex_text or '(empty)'}"


def has_root_or_admin() -> bool:
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def privilege_message() -> str:
    if os.name == "nt":
        return "Run PowerShell or Command Prompt as Administrator, then retry."
    return "Run with sudo (for example: sudo python3 main.py --interface 127.0.0.1), or grant CAP_NET_RAW/CAP_NET_ADMIN to the Python interpreter."


def open_raw_socket(interface: str, timeout: float) -> socket.socket:
    """Create the required IPv4 raw socket and bind it to the requested address."""
    try:
        capture_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        capture_socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        capture_socket.settimeout(timeout)
        # AF_INET raw sockets bind to a local IPv4 address, not an adapter name.
        capture_socket.bind((interface, 0))
        return capture_socket
    except PermissionError as exc:
        raise PermissionError(f"Raw socket permission denied. {privilege_message()}") from exc
    except OSError as exc:
        raise OSError(f"Could not bind raw socket to {interface!r}: {exc}") from exc


def matches_filter(packet: Packet, protocol: Optional[str], ip: Optional[str], ports: set[int]) -> bool:
    if protocol and packet.protocol != protocol:
        return False
    if ip and ip not in (packet.source_ip, packet.destination_ip):
        return False
    if ports and packet.source_port not in ports and packet.destination_port not in ports:
        return False
    return True


def capture_loop(capture_socket: socket.socket, output: queue.Queue[Packet], stop_event: threading.Event, protocol: Optional[str], ip: Optional[str], ports: set[int], stats: Counter) -> None:
    """Receive and parse packets without retaining an unbounded packet backlog."""
    while not stop_event.is_set():
        try:
            raw = capture_socket.recv(65535)
        except socket.timeout:
            continue
        except OSError:
            if not stop_event.is_set():
                stats["errors"] += 1
            break
        stats["received"] += 1
        try:
            packet = parse_ipv4_packet(raw)
        except PacketParseError:
            stats["malformed"] += 1
            continue
        if not matches_filter(packet, protocol, ip, ports):
            stats["filtered"] += 1
            continue
        stats["matched"] += 1
        try:
            output.put_nowait(packet)
        except queue.Full:
            stats["dropped"] += 1


def dashboard(packet_buffer: deque[Packet], stats: Counter, filter_text: str, started: float) -> Group:
    table = Table(expand=True, title="Captured packets", caption="Press Ctrl-C to stop")
    table.add_column("Time", style="dim", no_wrap=True)
    table.add_column("Flow", overflow="fold")
    table.add_column("Protocol", no_wrap=True)
    table.add_column("Size", justify="right", no_wrap=True)
    table.add_column("Summary", overflow="fold")
    colors = {"TCP": "cyan", "UDP": "green", "ICMP": "yellow"}
    for packet in packet_buffer:
        table.add_row(packet.timestamp.strftime("%H:%M:%S"), packet.endpoint_summary, Text(packet.protocol, style=colors.get(packet.protocol, "magenta")), f"{packet.size} B", packet.summary)
    elapsed = max(time.monotonic() - started, 0.001)
    stats_table = Table.grid(expand=True)
    stats_table.add_column(justify="left")
    stats_table.add_column(justify="right")
    stats_table.add_row(f"Received: {stats['received']}  Matched: {stats['matched']}  Filtered: {stats['filtered']}  Dropped: {stats['dropped']}  Malformed: {stats['malformed']}  Errors: {stats['errors']}", f"Rate: {stats['matched'] / elapsed:.1f} pkt/s")
    return Group(Panel(table, border_style="blue"), Panel(stats_table, title=f"Filter: {filter_text}"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Authorized IPv4 raw-socket packet sniffer with a Rich dashboard.")
    parser.add_argument("--interface", default="127.0.0.1", help="Local IPv4 address to bind (default: 127.0.0.1; AF_INET raw sockets do not accept adapter names).")
    parser.add_argument("--protocol", choices=("TCP", "UDP", "ICMP"), type=str.upper, help="Only display this transport protocol.")
    parser.add_argument("--ip", help="Only display packets whose source or destination matches this IPv4 address.")
    parser.add_argument("--port", type=int, action="append", help="Only display packets involving this port; repeat for multiple ports.")
    parser.add_argument("--max-rows", type=int, default=25, help="Maximum rows retained in the live table (default: 25).")
    parser.add_argument("--payload", action="store_true", help="Print payload ASCII and hex previews for matched packets.")
    parser.add_argument("--no-dashboard", action="store_true", help="Print packet summaries instead of using the live dashboard.")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    console = Console()
    if args.max_rows < 1 or args.max_rows > 500:
        console.print("[red]--max-rows must be between 1 and 500.[/red]")
        return 2
    if args.port and any(port < 1 or port > 65535 for port in args.port):
        console.print("[red]Ports must be between 1 and 65535.[/red]")
        return 2
    try:
        interface_ip = str(ipaddress.ip_address(args.interface))
        filter_ip = str(ipaddress.ip_address(args.ip)) if args.ip else None
    except ValueError as exc:
        console.print(f"[red]IPv4 address error: {exc}[/red]")
        return 2
    if not has_root_or_admin():
        console.print(f"[red]Administrator/root privileges are required for raw sockets.[/red] {privilege_message()}")
        return 1

    console.print("[bold yellow]Authorized-use notice:[/bold yellow] capture only traffic on networks you own or are explicitly authorized to monitor.")
    try:
        capture_socket = open_raw_socket(interface_ip, 0.5)
    except (PermissionError, OSError) as exc:
        console.print(f"[red]{exc}[/red]")
        return 1

    packets: queue.Queue[Packet] = queue.Queue(maxsize=max(args.max_rows * 4, 100))
    packet_buffer: deque[Packet] = deque(maxlen=args.max_rows)
    stats: Counter = Counter()
    stop_event = threading.Event()
    filter_text = f"protocol={args.protocol or 'ANY'}, ip={filter_ip or 'ANY'}, ports={','.join(map(str, args.port or [])) or 'ANY'}"
    worker = threading.Thread(target=capture_loop, args=(capture_socket, packets, stop_event, args.protocol, filter_ip, set(args.port or []), stats), daemon=True)
    worker.start()
    started = time.monotonic()
    console.print(f"[green]Listening on {interface_ip}. Press Ctrl-C to stop.[/green]")
    try:
        if args.no_dashboard:
            while True:
                packet = packets.get()
                print(f"{packet.timestamp.isoformat(timespec='seconds')} {packet.endpoint_summary} {packet.protocol} {packet.size}B {packet.summary}")
                if args.payload:
                    print(f"  {payload_preview(packet.payload)}")
        else:
            with Live(dashboard(packet_buffer, stats, filter_text, started), console=console, refresh_per_second=8, screen=False) as live:
                while True:
                    try:
                        while True:
                            packet = packets.get_nowait()
                            packet_buffer.append(packet)
                            if args.payload:
                                console.print(f"[dim]{packet.timestamp.isoformat(timespec='seconds')} {packet.endpoint_summary} | {payload_preview(packet.payload)}[/dim]")
                    except queue.Empty:
                        pass
                    live.update(dashboard(packet_buffer, stats, filter_text, started))
                    time.sleep(0.1)
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopping capture...[/yellow]")
    finally:
        stop_event.set()
        capture_socket.close()
        worker.join(timeout=1.0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
