import argparse
import json
import struct
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from scapy.all import ICMP, IP, IPv6, TCP, rdpcap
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
    icmp_admin_prohibited: int = 0
    icmp_fragmentation_needed: int = 0
    reset_after_handshake: bool = False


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

    client = None
    server = None
    client_ack = None
    server_ack = None
    established = False

    for packet in packets:
        stats.total += 1

        if IP in packet and isinstance(packet[IP].payload, TCP):
            ip = packet[IP]
            tcp = ip.payload
            flags = tcp.flags

            src = (ip.src, tcp.sport)
            dst = (ip.dst, tcp.dport)

            if flags.S and not flags.A:
                stats.syn += 1
                client = src
                server = dst
                client_ack = (tcp.seq + 1) % (2**32)
                server_ack = None
                established = False

            if flags.S and flags.A:
                stats.syn_ack += 1

                if (
                    src == server
                    and dst == client
                    and tcp.ack == client_ack
                ):
                    server_ack = (tcp.seq + 1) % (2**32)

            if (
                flags.A
                and not flags.S
                and not flags.R
                and src == client
                and dst == server
                and tcp.seq == client_ack
                and tcp.ack == server_ack
            ):
                established = True

            if flags.R:
                stats.rst += 1

                if established:
                    stats.reset_after_handshake = True

                established = False

            if flags.F:
                stats.fin += 1

        if ICMP in packet:
            icmp = packet[ICMP]

            if icmp.type == 3:
                stats.icmp_unreachable += 1

                if icmp.code == 3:
                    stats.icmp_port_unreachable += 1

                elif icmp.code == 4:
                    stats.icmp_fragmentation_needed += 1

                elif icmp.code == 13:
                    stats.icmp_admin_prohibited += 1

    return stats


def diagnose(stats):
    if stats.icmp_unreachable:
        messages = []

        if stats.icmp_port_unreachable:
            messages.append(
                "[!] ICMP Port Unreachable detected\n"
                "Possible cause: Closed destination port"
            )

        if stats.icmp_admin_prohibited:
            messages.append(
                "[!] ICMP Communication Administratively Prohibited "
                "(code 13)\n"
                "Check firewall rules and network policies"
            )

        if stats.icmp_fragmentation_needed:
            messages.append(
                "[!] ICMP Fragmentation Needed (code 4)\n"
                "Check path MTU and the Don't Fragment flag"
            )

        known = (
            stats.icmp_port_unreachable
            + stats.icmp_admin_prohibited
            + stats.icmp_fragmentation_needed
        )

        if stats.icmp_unreachable > known:
            messages.append(
                "[!] ICMP Destination Unreachable detected\n"
                "Check network connectivity and routing"
            )

        return "\n".join(messages)

    if stats.reset_after_handshake:
        return "[!] TCP connection established, then reset"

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
    supported = []
    skipped_ipv6 = 0

    for packet in packets:
        layer = packet

        while layer and not isinstance(layer, (IP, IPv6)):
            layer = layer.payload

        if isinstance(layer, IPv6):
            skipped_ipv6 += 1
        else:
            supported.append(packet)

    flows = group_flows(supported)

    report = {
        "total_packets": len(packets),
        "total_flows": len(flows),
        "skipped_ipv6": skipped_ipv6,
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
        packet for packet in supported if ICMP in packet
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

    if report["skipped_ipv6"]:
        print(
            f"[WARN] Skipped IPv6 packets: "
            f"{report['skipped_ipv6']}"
        )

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
