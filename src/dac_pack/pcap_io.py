"""Zero-dependency standard libpcap (DLT_EN10MB) reader and writer for IPv4/TCP/UDP/DNS packets."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from pathlib import Path

PCAP_GLOBAL_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


@dataclass
class PacketRecord:
    timestamp: float
    proto: str  # "dns", "http", "tcp", "udp"
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    payload: bytes
    dns_query: str = ""


def _ipv4_checksum(header: bytes) -> int:
    if len(header) % 2 == 1:
        header += b"\x00"
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _encode_dns_query(domain: str, txid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = (
        b"".join(
            bytes([len(label)]) + label.encode("ascii") for label in domain.rstrip(".").split(".")
        )
        + b"\x00"
    )
    question = qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + question


def _decode_dns_query(payload: bytes) -> str:
    if len(payload) < 13:
        return ""
    idx = 12
    labels: list[str] = []
    while idx < len(payload):
        length = payload[idx]
        if length == 0:
            break
        if length & 0xC0:
            break
        idx += 1
        if idx + length > len(payload):
            break
        labels.append(payload[idx : idx + length].decode("ascii", errors="ignore"))
        idx += length
    return ".".join(labels)


def _build_eth_ipv4_frame(
    src_ip: str,
    dst_ip: str,
    proto_num: int,
    transport_segment: bytes,
) -> bytes:
    eth_hdr = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00"
    total_len = 20 + len(transport_segment)
    src_bytes = socket.inet_aton(src_ip)
    dst_bytes = socket.inet_aton(dst_ip)
    ip_hdr_no_csum = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total_len, 0x1234, 0, 64, proto_num, 0, src_bytes, dst_bytes
    )
    csum = _ipv4_checksum(ip_hdr_no_csum)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total_len, 0x1234, 0, 64, proto_num, csum, src_bytes, dst_bytes
    )
    return eth_hdr + ip_hdr + transport_segment


def build_udp_dns_frame(
    src_ip: str, dst_ip: str, src_port: int, dst_port: int, domain: str
) -> bytes:
    dns_payload = _encode_dns_query(domain)
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, 8 + len(dns_payload), 0)
    return _build_eth_ipv4_frame(src_ip, dst_ip, 17, udp_hdr + dns_payload)


def build_tcp_frame(
    src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes
) -> bytes:
    tcp_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, 1000, 1, (5 << 4), 0x18, 65535, 0, 0)
    return _build_eth_ipv4_frame(src_ip, dst_ip, 6, tcp_hdr + payload)


def write_pcap(path: Path, timed_frames: list[tuple[float, bytes]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        fh.write(PCAP_GLOBAL_HEADER)
        for ts, frame in timed_frames:
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)


def read_pcap(path: Path) -> list[PacketRecord]:
    data = path.read_bytes()
    if len(data) < 24:
        return []

    magic = struct.unpack("<I", data[:4])[0]
    endian = "<" if magic == 0xA1B2C3D4 else ">"
    offset = 24
    records: list[PacketRecord] = []

    while offset + 16 <= len(data):
        sec, usec, incl_len, _orig_len = struct.unpack(f"{endian}IIII", data[offset : offset + 16])
        offset += 16
        frame = data[offset : offset + incl_len]
        offset += incl_len
        if len(frame) < 34:
            continue

        eth_type = struct.unpack("!H", frame[12:14])[0]
        if eth_type != 0x0800:
            continue

        ip_start = 14
        ihl = (frame[ip_start] & 0x0F) * 4
        proto_num = frame[ip_start + 9]
        src_ip = socket.inet_ntoa(frame[ip_start + 12 : ip_start + 16])
        dst_ip = socket.inet_ntoa(frame[ip_start + 16 : ip_start + 20])
        l4_start = ip_start + ihl
        ts = sec + (usec / 1_000_000.0)

        if proto_num == 17 and len(frame) >= l4_start + 8:
            src_port, dst_port, _ulen, _ucsum = struct.unpack(
                "!HHHH", frame[l4_start : l4_start + 8]
            )
            payload = frame[l4_start + 8 :]
            dns_q = _decode_dns_query(payload) if dst_port == 53 else ""
            records.append(
                PacketRecord(
                    timestamp=ts,
                    proto="dns" if dst_port == 53 else "udp",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    payload=payload,
                    dns_query=dns_q,
                )
            )
        elif proto_num == 6 and len(frame) >= l4_start + 20:
            src_port, dst_port = struct.unpack("!HH", frame[l4_start : l4_start + 4])
            data_offset = ((frame[l4_start + 12] >> 4) & 0x0F) * 4
            payload = frame[l4_start + data_offset :]
            records.append(
                PacketRecord(
                    timestamp=ts,
                    proto="tcp",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    payload=payload,
                )
            )

    return records
