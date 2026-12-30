"""Generate a synthetic PCAP containing attack traffic and benign baseline traffic."""

from __future__ import annotations

from pathlib import Path

from dac_pack.pcap_io import build_tcp_frame, build_udp_dns_frame, write_pcap


def generate_attack_suite_pcap(out_path: Path) -> None:
    timed_frames: list[tuple[float, bytes]] = []
    base_ts = 1_710_000_000.0

    # 1. Benign DNS queries
    for i, domain in enumerate(["www.google.com", "github.com", "updates.ubuntu.com"]):
        frame = build_udp_dns_frame("10.0.1.15", "8.8.8.8", 51000 + i, 53, domain)
        timed_frames.append((base_ts + i, frame))

    # 2. Malicious DNS tunneling query (triggers SID 9000001)
    timed_frames.append(
        (
            base_ts + 10.0,
            build_udp_dns_frame(
                "10.0.1.42",
                "8.8.8.8",
                52001,
                53,
                "4a7f9c2e81b04d3e9a2c1f8b7d6e5a4c9f01.c2tunnel.test",
            ),
        )
    )

    # 3. Malicious HTTP C2 beacon (triggers SID 9000002)
    c2_http = (
        b"GET /api/v1/checkin?id=ws-042 HTTP/1.1\r\n"
        b"Host: 198.51.100.42\r\n"
        b"User-Agent: Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)\r\n\r\n"
    )
    timed_frames.append(
        (base_ts + 20.0, build_tcp_frame("10.0.1.42", "198.51.100.42", 49152, 80, c2_http))
    )

    # 4. Benign HTTP traffic (should NOT trigger)
    benign_http = (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)\r\n\r\n"
    )
    timed_frames.append(
        (base_ts + 25.0, build_tcp_frame("10.0.1.15", "93.184.216.34", 49200, 80, benign_http))
    )

    # 5. SMB PsExec lateral movement (triggers SID 9000003)
    timed_frames.append(
        (
            base_ts + 30.0,
            build_tcp_frame(
                "10.0.1.42", "10.0.1.10", 50123, 445, b"\\\\10.0.1.10\\ADMIN$\\PSEXESVC.exe"
            ),
        )
    )

    # 6. SSH brute-force burst: 6 connections in 15s (triggers SID 9000004)
    for i in range(6):
        timed_frames.append(
            (
                base_ts + 40.0 + (i * 2.5),
                build_tcp_frame(
                    "203.0.113.88", "10.0.1.10", 41000 + i, 22, b"SSH-2.0-OpenSSH_8.9p1\r\n"
                ),
            )
        )

    write_pcap(out_path, timed_frames)
    print(f"Generated {len(timed_frames)} packets -> {out_path}")


if __name__ == "__main__":
    generate_attack_suite_pcap(Path("fixtures/pcaps/attack_suite.pcap"))
