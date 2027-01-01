import argparse
import json
import struct
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from scapy.all import ICMP, IP, TCP, rdpcap
from scapy.error import Scapy_Exception

from flows import group_flows


@dataclass
class PacketStats:
    total: int = 0
    syn: int = 0
    syn_ack: int = 0
    rst: int = 0
    fin: int = 0
    icmp_unreachable: int = 0
    icmp_port_unreachable: int = 0


class CaptureError(Exception):
    """Raised when a capture file cannot be processed."""


def load_packets(filename):
    path = Path(filename)

    try:
        if path.is_dir():
            raise CaptureError(f"Expected a file: {filename}")

        if path.stat().st_size == 0:
            raise CaptureError(f"Empty file: {filename}")

        packets = rdpcap(str(path))

    except FileNotFoundError:
        raise CaptureError(f"File not found: {filename}") from None

    except PermissionError:
        raise CaptureError(f"Permission denied: {filename}") from None

    except (Scapy_Exception, EOFError, struct.error, ValueError):
        raise CaptureError(
            f"Invalid or unsupported capture file: {filename}"
        ) from None

    except OSError as error:
        raise CaptureError(
            f"Unable to read file: {error}"
        ) from None

    if len(packets) == 0:
        raise CaptureError(f"No packets found: {filename}")

    return packets


def analyze_packets(packets):
    stats = PacketStats()

    for packet in packets:
        stats.total += 1

        if TCP in packet:
            flags = packet[TCP].flags

            if flags.S and not flags.A:
                stats.syn += 1

            if flags.S and flags.A:
                stats.syn_ack += 1

            if flags.R:
                stats.rst += 1

            if flags.F:
                stats.fin += 1

        if ICMP in packet:
            icmp = packet[ICMP]

            if icmp.type == 3:
                stats.icmp_unreachable += 1

                if icmp.code == 3:
                    stats.icmp_port_unreachable += 1

    return stats


def diagnose(stats):
    if stats.icmp_port_unreachable > 0:
        return (
            "[!] ICMP Port Unreachable detected\n"
            "Possible cause: Closed destination port"
        )

    if stats.icmp_unreachable > 0:
        return (
            "[!] ICMP Destination Unreachable detected\n"
            "Check network connectivity and routing"
        )

    if stats.rst > 0 and stats.syn > 0 and stats.syn_ack == 0:
        return (
            "[!] TCP connection refused\n"
            "Possible cause: Closed port or active rejection"
        )

    if stats.syn > 1 and stats.syn_ack == 0 and stats.rst == 0:
        return (
            "[!] Multiple unanswered TCP SYN packets\n"
            "Possible cause: Network filtering or packet loss"
        )

    if (
        stats.syn > 0
        and stats.syn_ack > 0
        and stats.fin > 0
        and stats.rst == 0
    ):
        return "[+] Traffic consistent with a normal TCP connection"

    return "[?] Insufficient evidence for diagnosis"


def build_report(packets):
    flows = group_flows(packets)

    report = {
        "total_packets": len(packets),
        "total_flows": len(flows),
        "flows": [],
        "icmp": None,
    }

    for index, (key, flow) in enumerate(flows.items(), 1):
        protocol = key[4]

        first_ip = flow[0][IP]
        transport = first_ip.payload

        stats = analyze_packets(flow)

        flow_report = {
            "flow_id": index,
            "protocol": protocol,
            "source_ip": first_ip.src,
            "source_port": transport.sport,
            "destination_ip": first_ip.dst,
            "destination_port": transport.dport,
            "statistics": asdict(stats),
            "diagnosis": diagnose(stats),
        }

        report["flows"].append(flow_report)

    icmp_packets = [
        packet for packet in packets if ICMP in packet
    ]

    if icmp_packets:
        stats = analyze_packets(icmp_packets)

        report["icmp"] = {
            "statistics": asdict(stats),
            "diagnosis": diagnose(stats),
        }

    return report


def print_report(stats, diagnosis):
    print(f"Total packets: {stats['total']}")
    print(f"SYN: {stats['syn']}")
    print(f"SYN-ACK: {stats['syn_ack']}")
    print(f"RST: {stats['rst']}")
    print(f"FIN: {stats['fin']}")
    print(f"ICMP Unreachable: {stats['icmp_unreachable']}")
    print(
        f"ICMP Port Unreachable: "
        f"{stats['icmp_port_unreachable']}"
    )

    print("\n" + "=" * 45)
    print("NETWORK DIAGNOSIS")
    print("=" * 45)
    print(diagnosis)
    print("=" * 45)


def print_text_report(report):
    print(f"Total packets: {report['total_packets']}")
    print(f"Total flows: {report['total_flows']}")

    for flow in report["flows"]:
        print("\n" + "=" * 45)
        print(f"FLOW #{flow['flow_id']}")
        print(f"Protocol: {flow['protocol']}")

        print(
            f"{flow['source_ip']}:{flow['source_port']}"
            f" <-> "
            f"{flow['destination_ip']}:{flow['destination_port']}"
        )

        print("=" * 45)

        print_report(
            flow["statistics"],
            flow["diagnosis"],
        )

    if report["icmp"]:
        print("\nICMP ANALYSIS")

        print_report(
            report["icmp"]["statistics"],
            report["icmp"]["diagnosis"],
        )

    if not report["flows"] and not report["icmp"]:
        print("[INFO] No supported TCP, UDP or ICMP traffic found.")


def analyze_flows(packets):
    report = build_report(packets)
    print_text_report(report)


def main():
    parser = argparse.ArgumentParser(
        description="KubePacketLens - Network Packet Analyzer"
    )

    parser.add_argument(
        "file",
        help="Path to the capture file",
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Output analysis results in JSON format",
    )

    args = parser.parse_args()

    try:
        packets = load_packets(args.file)

    except CaptureError as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1

    report = build_report(packets)

    if args.json:
        print(json.dumps(report, indent=4))
    else:
        print(f"Capture file: {args.file}")
        print_text_report(report)

    return 0


if __name__ == "__main__":
    sys.exit(main())
